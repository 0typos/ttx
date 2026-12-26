//! Upgrade a pinned capture without detaching a hook or copying a ring.
//! The staging lock serializes writers. Slot zero of ACTIVE selects one of
//! two complete sets of targets. Entries 1 and 2 hold their object IDs,
//! entries 3 and 4 fingerprint the corresponding kernel program IDs.

use aya::maps::ProgramArray;
use aya_obj::{EbpfSectionKind, Object, ProgramSection};

use super::*;

// Bump for incompatible semantics even when field widths stay identical:
// in-flight entries/exits, privacy inheritance, budgets and handoff rules
// must interoperate in BOTH directions (an upgrade may be rolled back).
const ABI: u64 = 2;
const ACTIVE: &str = "ACTIVE";
pub(super) const EXTRA_MAPS: [&str; 7] = [
    "CMD_OF",
    "OUT_BUDGET",
    "OUTPUT_WRITE",
    "PROCESS_WOKE",
    "SPLICE_AT",
    "SPLICE_TO",
    "EXITED_GROUPS",
];

/// Whether the pinned set was installed with stable entry points and their tables.
pub(super) fn installed(dir: &Path) -> bool {
    dir.join(ACTIVE).exists()
}

pub(super) fn table(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("targets-{name}"))
}

// (program, kernel function or empty for tracepoints, optional)
fn hooks() -> impl Iterator<Item = (&'static str, &'static str, bool)> {
    TRACEPOINTS
        .into_iter()
        .map(|(name, _, _)| (name, "", false))
        .chain(
            FENTRIES
                .into_iter()
                .chain(TASK_HOOKS)
                .chain(FEXITS)
                .chain([OUTPUT_HOOK, OUTPUT_AGAIN, EXEC_MARKS])
                .map(|(name, function)| (name, function, false)),
        )
        .chain([(OWNER_HOOK.0, OWNER_HOOK.1, true)])
        .chain(
            SPLICE_HOOKS
                .into_iter()
                .flat_map(|(entry, exit, f)| [(entry, f, true), (exit, f, true)]),
        )
}

pub(super) fn pins(dir: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    EXTRA_MAPS
        .into_iter()
        .chain([ACTIVE])
        .map(|name| dir.join(name))
        .chain(hooks().map(|(name, _, _)| table(dir, name)))
}

// Recording levels can detach links while another process stages. Program
// tables are stable for the lifetime of this install, even while detached.
fn has_table(dir: &Path, name: &str) -> Result<bool, LoadError> {
    let path = table(dir, name);
    path.try_exists().map_err(|e| LoadError::PinDir(path, e))
}

fn available(loaded: &Loaded, name: &str) -> bool {
    if name == OWNER_HOOK.0 {
        loaded.owner
    } else {
        loaded.splice
    }
}

fn active(dir: &Path) -> Result<Array<MapData, u64>, LoadError> {
    Array::try_from(pinned_map(dir, ACTIVE)?).map_err(|e| LoadError::Map(ACTIVE, e))
}

fn slot(state: &Array<MapData, u64>) -> Result<u32, LoadError> {
    match state.get(&0, 0).map_err(|e| LoadError::Map(ACTIVE, e))? {
        n @ 0..=1 => Ok(n as u32),
        _ => Err(LoadError::Live("invalid active slot")),
    }
}

// Aya exposes only writes on ProgramArray. A kernel lookup on this map
// returns the program ID as u32. Use a read-only view after checking its
// type and key/value widths. An empty slot must fail the lookup.
fn targets_id(dir: &Path, index: u32) -> Result<u64, LoadError> {
    let mut ids = Vec::new();
    // Every build must read this proof on another's pins, or it refuses to start on them: a hook
    // added since the first is left out, and the fingerprint tells the two sets apart.
    let added = [OUTPUT_AGAIN.0, NEW_TASK_AGAIN.0, EXEC_MARKS.0];
    for (name, _, optional) in hooks().filter(|(name, ..)| !added.contains(name)) {
        if optional && !has_table(dir, name)? {
            continue;
        }
        let map = MapData::from_pin(table(dir, name))
            .and_then(Map::from_map_data)
            .map_err(|e| LoadError::Map(name, e))?;
        let Map::ProgramArray(data) = map else {
            return Err(LoadError::WrongMapType(name));
        };
        let id = Array::<_, u32>::try_from(Map::Array(data))
            .and_then(|array| array.get(&index, 0))
            .map_err(|e| LoadError::Map(name, e))?;
        ids.extend(id.to_le_bytes());
    }
    Ok(object_id(&ids))
}

fn identify(dir: &Path, state: &Array<MapData, u64>, index: u32) -> Result<u64, LoadError> {
    let read = |key| state.get(&key, 0).map_err(|e| LoadError::Map(ACTIVE, e));
    if read(index + 3)? != targets_id(dir, index)? {
        return Err(LoadError::Live("program table changed"));
    }
    read(index + 1)
}

fn seal(dir: &Path, state: &mut Array<MapData, u64>, index: u32, id: u64) -> Result<(), LoadError> {
    let proof = targets_id(dir, index)?;
    state
        .set(index + 3, proof, 0)
        .and_then(|()| state.set(index + 1, id, 0))
        .map_err(|e| LoadError::Map(ACTIVE, e))
}

pub(super) fn initialize(dir: &Path, id: u64) -> Result<(), LoadError> {
    seal(dir, &mut active(dir)?, 0, id)
}

/// The kernel is authoritative, including after a crash at the switch.
pub fn current(dir: &Path) -> Result<u64, LoadError> {
    let state = active(dir)?;
    identify(dir, &state, slot(&state)?)
}

/// Seal the exact set of kernel maps, ABI, dispatcher and user slice in
/// the store. Never assume that an existing pin has the ELF's layout.
pub fn fingerprint(dir: &Path, object: &[u8], dispatcher: &[u8]) -> Result<String, LoadError> {
    use ttx_bpf_event::{ARGS_VERSION, EVENT_VERSION, OUT_VERSION};

    let mut elf = Object::parse(object).map_err(|_| LoadError::Live("invalid ELF"))?;
    let mut bytes = Vec::new();
    for n in [
        ABI,
        object_id(dispatcher),
        user_slice_id(),
        EVENT_VERSION.into(),
        ARGS_VERSION.into(),
        OUT_VERSION.into(),
    ] {
        bytes.extend(n.to_le_bytes());
    }
    for (_, category, event) in TRACEPOINTS {
        bytes.extend(category.as_bytes());
        bytes.push(0);
        bytes.extend(event.as_bytes());
        bytes.push(0);
    }
    for name in PINNED_MAPS.into_iter().chain(EXTRA_MAPS) {
        let info = checked_map(&dir.join(name), name, &mut elf)?;
        bytes.extend(name.as_bytes());
        bytes.extend(info.id().to_le_bytes());
        bytes.extend(info.max_entries().to_le_bytes());
    }
    // Not shared by such a set: only one program runs at an event there, so a release starts with
    // its own empty one. Shared, it would make every release from before it one to drain for.
    elf.maps.remove("TAKEN");
    // Never offered in such a set.
    elf.maps.remove(ENDS_MAP);
    if elf
        .maps
        .values()
        .any(|map| map.section_kind() != EbpfSectionKind::Rodata)
    {
        return Err(LoadError::Live("unrecognized mutable map"));
    }
    let selector = MapInfo::from_pin(dir.join(ACTIVE)).map_err(|e| LoadError::Map(ACTIVE, e))?;
    bytes.extend(selector.id().to_le_bytes());
    for (name, function, optional) in hooks() {
        let program = elf
            .programs
            .remove(name)
            .ok_or(LoadError::MissingProgram(name))?;
        bytes.push(match program.section {
            ProgramSection::TracePoint => 0,
            ProgramSection::FEntry { sleepable: false } => 1,
            ProgramSection::FExit { sleepable: false } => 2,
            _ => return Err(LoadError::Live("unsupported hook type")),
        });
        if optional && !has_table(dir, name)? {
            continue;
        }
        if optional {
            bytes.push(u8::from(link_pin(dir, name).exists()));
        }
        let targets = MapInfo::from_pin(table(dir, name)).map_err(|e| LoadError::Map(name, e))?;
        bytes.extend(name.as_bytes());
        bytes.extend(function.as_bytes());
        bytes.extend(targets.id().to_le_bytes());
    }
    // Not part of such a set.
    for (name, _) in LIFETIMES_AGAIN.into_iter().chain(WRITES_AGAIN) {
        elf.programs.remove(name);
    }
    if !elf.programs.is_empty() {
        return Err(LoadError::Live("unrecognized hook"));
    }
    Ok(format!("live-{:016x}", object_id(&bytes)))
}

/// Populate slot 0 before attaching. Swap the unloaded entry points into
/// the object so normal attachment, level changes and program pins all use
/// the dispatchers. Only the target tables retain the payload programs.
pub(super) fn install(
    loaded: &mut Loaded,
    dir: &Path,
    dispatcher: &[u8],
) -> Result<Vec<Map>, LoadError> {
    let mut maps = Vec::new();
    let mut loader = EbpfLoader::new();
    loader
        .btf(None)
        .map_pin_path(ACTIVE, dir.join(ACTIVE))
        .map_pin_path(PRIVACY_STOP_MAP, dir.join(PRIVACY_STOP_MAP));
    for (name, function, optional) in hooks() {
        if optional && !available(loaded, name) {
            continue;
        }
        let (target, entry) = match load_target(loaded, name, function) {
            Ok(pair) => pair,
            Err(e) if optional => {
                eprintln!("ttxd: optional hook {name} unavailable: {e}");
                continue;
            }
            Err(e) => return Err(e),
        };
        let mut front = loader
            .map_pin_path("TARGETS", table(dir, name))
            .load(dispatcher)?;
        put(dir, name, 0, target)?;

        // Relocations use these exact FDs on attach and later reattach.
        for map in [ACTIVE, PRIVACY_STOP_MAP, "TARGETS"] {
            maps.push(take_map(&mut front, map)?);
        }
        std::mem::swap(
            target,
            front
                .program_mut(entry)
                .ok_or(LoadError::MissingProgram(entry))?,
        );
    }
    Ok(maps)
}

fn load_target<'a>(
    loaded: &'a mut Loaded,
    name: &'static str,
    function: &str,
) -> Result<(&'a mut Program, &'static str), LoadError> {
    let target = loaded
        .ebpf
        .program_mut(name)
        .ok_or(LoadError::MissingProgram(name))?;
    let (entry, result) = match target {
        Program::TracePoint(tp) => ("dispatch_tp", tp.load()),
        Program::FEntry(p) => ("dispatch_entry", p.load(function, &loaded.kbtf)),
        Program::FExit(p) => ("dispatch_exit", p.load(function, &loaded.kbtf)),
        _ => return Err(LoadError::MissingProgram(name)),
    };
    result.map_err(|e| LoadError::Program(name, e))?;
    Ok((target, entry))
}

fn put(dir: &Path, name: &'static str, slot: u32, target: &Program) -> Result<(), LoadError> {
    let fd = target.fd().map_err(|e| LoadError::Program(name, e))?;
    MapData::from_pin(table(dir, name))
        .and_then(Map::from_map_data)
        .and_then(ProgramArray::try_from)
        .and_then(|mut table| table.set(slot, fd, 0))
        .map_err(|e| LoadError::Map(name, e))
}

/// Under the staging lock, verify the candidate while the current recorder
/// still drains the rings. A rejected program cannot affect any active hook.
pub fn stage(dir: &Path, object: &[u8], dispatcher: &[u8], marker: &str) -> Result<(), LoadError> {
    if fingerprint(dir, object, dispatcher)? != marker {
        return Err(LoadError::Live("pins changed before staging"));
    }
    let mut state = active(dir)?;
    let next = 1 - slot(&state)?;
    let id = object_id(object);
    if id != 0 && identify(dir, &state, next).ok() == Some(id) {
        return Ok(());
    }

    // Invalidate the previous candidate before touching its first table.
    state
        .set(next + 1, 0u64, 0)
        .map_err(|e| LoadError::Map(ACTIVE, e))?;
    let mut loaded = Loaded::new(object, Some(dir), true)?;
    if !loaded.reads_files {
        return Err(LoadError::Live("cannot resolve privacy offsets"));
    }
    for (name, function, optional) in hooks() {
        if optional {
            if !has_table(dir, name)? {
                continue;
            }
            if !available(&loaded, name) {
                return Err(LoadError::Live("cannot resolve installed optional hook"));
            }
        }
        let (target, _) = load_target(&mut loaded, name, function)?;
        put(dir, name, next, target)?;
    }
    seal(dir, &mut state, next, id)
}

/// With both locks held, change only the selector. The old targets stay
/// callable for in-flight events and for an immediate rollback.
pub fn activate(dir: &Path, id: u64) -> Result<(), LoadError> {
    let mut state = active(dir)?;
    let next = 1 - slot(&state)?;
    if identify(dir, &state, next)? != id {
        return Err(LoadError::Live("staged programs changed"));
    }
    state
        .set(0, u64::from(next), 0)
        .map_err(|e| LoadError::Map(ACTIVE, e))
}
