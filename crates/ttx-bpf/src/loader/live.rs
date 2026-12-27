//! Upgrade a pinned capture without detaching a hook or copying a ring.
//! The staging lock serializes writers. Slot zero of ACTIVE selects one of
//! two complete sets of targets. Entries 1 and 2 hold their object IDs,
//! entries 3 and 4 fingerprint the corresponding kernel program IDs.

use aya::maps::MapType;
use aya_obj::{EbpfSectionKind, ProgramSection};
use rsl_ebpf::loader::ProgramTable;
use rsl_ebpf::maps::Layout;
use rsl_ebpf::switch::{self, Control, Slot};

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

// The first three values and the order in hooks() are part of the live ABI.
#[derive(Clone, Copy)]
enum Kind {
    TracePoint = 0,
    Entry = 1,
    Exit = 2,
    BtfTracePoint = 3, // Direct mode only.
}

impl Kind {
    fn require(self, elf: &mut Inventory, name: &'static str) -> Result<(), LoadError> {
        let section = elf
            .programs
            .remove(name)
            .ok_or(LoadError::MissingProgram(name))?;
        match (self, section) {
            (Self::TracePoint, ProgramSection::TracePoint)
            | (Self::Entry, ProgramSection::FEntry { sleepable: false })
            | (Self::Exit, ProgramSection::FExit { sleepable: false })
            | (Self::BtfTracePoint, ProgramSection::BtfTracePoint) => Ok(()),
            _ => Err(LoadError::Program(
                name,
                ProgramError::UnexpectedProgramType,
            )),
        }
    }
}

// (program, kernel function or empty for tracepoints, optional, section)
fn hooks() -> impl Iterator<Item = (&'static str, &'static str, bool, Kind)> {
    TRACEPOINTS
        .into_iter()
        .map(|(name, _, _)| (name, "", false, Kind::TracePoint))
        .chain(
            FENTRIES
                .into_iter()
                .chain(TASK_HOOKS)
                .map(|(name, function)| (name, function, false, Kind::Entry)),
        )
        .chain(
            FEXITS
                .into_iter()
                .chain([OUTPUT_HOOK, OUTPUT_AGAIN, EXEC_MARKS])
                .map(|(name, function)| (name, function, false, Kind::Exit)),
        )
        .chain([(OWNER_HOOK.0, OWNER_HOOK.1, true, Kind::Exit)])
        .chain(SPLICE_HOOKS.into_iter().flat_map(|(entry, exit, f)| {
            [(entry, f, true, Kind::Entry), (exit, f, true, Kind::Exit)]
        }))
}

fn tables(dir: &Path) -> impl Iterator<Item = (&'static str, PathBuf)> + '_ {
    hooks().map(|(name, ..)| (name, table(dir, name)))
}

// Even an unpinned link can run until its last observer releases it.
// Closing the last userspace reference clears a program array's targets.
pub(super) fn retiring_tables(dir: &Path) -> Result<Vec<MapData>, LoadError> {
    let dispatched = pin_exists(&dir.join(ACTIVE))?;
    let mut held = Vec::new();
    for (name, path) in tables(dir) {
        if !pin_exists(&path)? {
            continue;
        }
        let map = MapData::from_pin(path).map_err(|e| LoadError::Map(name, e))?;

        // Older releases unpinned ACTIVE first. Distinguish leftover
        // targets from direct mode's links, programs and ends map.
        if !dispatched {
            let info = map.info().map_err(|e| LoadError::Map(name, e))?;
            if info.name() != b"TARGETS" || info.map_type().ok() != Some(MapType::ProgramArray) {
                continue;
            }
        }
        held.push(map);
    }
    Ok(held)
}

pub(super) fn pins(dir: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    EXTRA_MAPS
        .into_iter()
        .map(|name| dir.join(name))
        .chain(tables(dir).map(|(_, path)| path))
        .chain([dir.join(ACTIVE)])
}

// Recording levels can detach links while another process stages. Program
// tables are stable for the lifetime of this install, even while detached.
fn has_table(dir: &Path, name: &str) -> Result<bool, LoadError> {
    pin_exists(&table(dir, name))
}

fn available(loaded: &Loaded, name: &str) -> bool {
    if name == OWNER_HOOK.0 {
        loaded.owner
    } else {
        loaded.splice
    }
}

struct Active<'a> {
    dir: &'a Path,
    state: Array<MapData, u64>,
}

impl From<switch::Fault> for LoadError {
    fn from(fault: switch::Fault) -> Self {
        Self::Live(fault.message())
    }
}

fn active(dir: &Path) -> Result<Active<'_>, LoadError> {
    Ok(Active {
        dir,
        state: typed_pin(dir, ACTIVE)?,
    })
}

impl Control for Active<'_> {
    type Error = LoadError;

    fn read(&self, index: u32) -> Result<u64, LoadError> {
        self.state
            .get(&index, 0)
            .map_err(|e| LoadError::Map(ACTIVE, e))
    }

    fn write(&mut self, index: u32, value: u64) -> Result<(), LoadError> {
        self.state
            .set(index, value, 0)
            .map_err(|e| LoadError::Map(ACTIVE, e))
    }

    fn fingerprint(&self, slot: Slot) -> Result<u64, LoadError> {
        let dir = self.dir;
        let mut ids = Vec::new();
        // Every build must read this proof on another's pins, or it refuses to start on them: a hook
        // added since the first is left out, and the fingerprint tells the two sets apart.
        let added = [OUTPUT_AGAIN.0, NEW_TASK_AGAIN.0, EXEC_MARKS.0];
        for (name, _, optional, _) in hooks().filter(|(name, ..)| !added.contains(name)) {
            if optional && !has_table(dir, name)? {
                continue;
            }
            let id = ProgramTable::open(table(dir, name))
                .and_then(|table| table.program_id(slot.index()))
                .map_err(|e| LoadError::Map(name, e))?;
            ids.extend(id.to_le_bytes());
        }
        Ok(object_id(&ids))
    }
}

pub(super) fn initialize(dir: &Path, id: u64) -> Result<(), LoadError> {
    switch::initialize(&mut active(dir)?, id)
}

/// The kernel is authoritative, including after a crash at the switch.
pub fn current(dir: &Path) -> Result<u64, LoadError> {
    switch::current(&active(dir)?)
}

fn check_stop(elf: &Inventory) -> Result<(), LoadError> {
    let spec = elf
        .maps
        .get(PRIVACY_STOP_MAP)
        .ok_or(LoadError::MissingMap(PRIVACY_STOP_MAP))?;
    let expected = Layout {
        kind: MapType::Array as u32,
        key_size: 4,
        value_size: 4,
        max_entries: 1,
        flags: 0,
    };
    if spec.layout != expected {
        return Err(LoadError::WrongMapType(PRIVACY_STOP_MAP));
    }
    Ok(())
}

/// A live fingerprint includes the section of even an optional target.
/// A direct install can omit these targets and adds two BTF tracepoints.
pub(super) fn check_payload(elf: &mut Inventory, dispatched: bool) -> Result<(), LoadError> {
    check_stop(elf)?;
    for (name, _, optional, kind) in hooks() {
        if dispatched || !optional {
            kind.require(elf, name)?;
        }
    }
    if dispatched {
        for (name, _) in LIFETIMES_AGAIN.into_iter().chain(WRITES_AGAIN) {
            elf.programs.remove(name);
        }
        if !elf.programs.is_empty() {
            return Err(LoadError::Live("unrecognized hook"));
        }

        // TAKEN and LAST_CID are private per generation and ENDS is never offered in live mode.
        for (name, map) in &elf.maps {
            let name = name.as_str();
            if map.section != EbpfSectionKind::Rodata
                && !matches!(name, "TAKEN" | "LAST_CID" | ENDS_MAP)
                && !PINNED_MAPS.contains(&name)
                && !EXTRA_MAPS.contains(&name)
            {
                return Err(LoadError::Live("unrecognized mutable map"));
            }
        }
    } else {
        for (name, _) in LIFETIMES_AGAIN {
            Kind::BtfTracePoint.require(elf, name)?;
        }
    }
    Ok(())
}

/// Check the dispatcher before removing a single link. A payload object
/// is also a valid BPF ELF with no required dispatcher overrides.
pub(super) fn dispatcher_inventory(image: &Image<'_>) -> Result<Inventory, LoadError> {
    let mut front = image.inventory()?;
    Kind::TracePoint.require(&mut front, "dispatch_tp")?;
    Kind::Entry.require(&mut front, "dispatch_entry")?;
    Kind::Exit.require(&mut front, "dispatch_exit")?;
    check_stop(&front)?;
    for (name, kind, value_size, max_entries) in [
        (ACTIVE, MapType::Array, 8, 5),
        ("TARGETS", MapType::ProgramArray, 4, 2),
    ] {
        let expected = Layout {
            kind: kind as u32,
            key_size: 4,
            value_size,
            max_entries,
            flags: 0,
        };
        let actual = front.maps.get(name).ok_or(LoadError::MissingMap(name))?;
        if actual.layout != expected {
            return Err(LoadError::WrongMapType(name));
        }
    }
    Ok(front)
}

/// Seal the exact set of kernel maps, ABI, dispatcher and user slice in
/// the store. Never assume that an existing pin has the ELF's layout.
pub fn fingerprint(dir: &Path, object: &[u8], dispatcher: &[u8]) -> Result<String, LoadError> {
    use ttx_bpf_event::{ARGS_VERSION, EVENT_VERSION, OUT_VERSION};

    let mut elf = Image::parse(object)?.inventory()?;
    check_payload(&mut elf, true)?;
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
    let mut front = dispatcher_inventory(&Image::parse(dispatcher)?)?;
    let selector = checked_map(&dir.join(ACTIVE), ACTIVE, &mut front)?;
    let table_spec = front
        .maps
        .get("TARGETS")
        .ok_or(LoadError::MissingMap("TARGETS"))?;
    bytes.extend(selector.id().to_le_bytes());
    for (name, function, optional, kind) in hooks() {
        bytes.push(kind as u8);
        if optional && !has_table(dir, name)? {
            continue;
        }
        if optional {
            bytes.push(u8::from(link_pin(dir, name).exists()));
        }
        let targets = check_layout(&table(dir, name), "TARGETS", table_spec)?;
        bytes.extend(name.as_bytes());
        bytes.extend(function.as_bytes());
        bytes.extend(targets.id().to_le_bytes());
    }
    Ok(format!("live-{:016x}", object_id(&bytes)))
}

/// Populate slot 0 before attaching. Swap the unloaded entry points into
/// the object so normal attachment, level changes and program pins all use
/// the dispatchers. Only the target tables retain the payload programs.
pub(super) fn install(
    loaded: &mut Loaded,
    dir: &Path,
    mut loader: image::Prepared<'_, '_>,
) -> Result<Vec<Map>, LoadError> {
    let mut maps = Vec::new();
    loader
        .btf(None)
        .map_pin_path(ACTIVE, dir.join(ACTIVE))
        .map_pin_path(PRIVACY_STOP_MAP, dir.join(PRIVACY_STOP_MAP));
    for (name, function, optional, _) in hooks() {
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
        let mut front = loader.map_pin_path("TARGETS", table(dir, name)).load()?;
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
    ProgramTable::open(table(dir, name))
        .and_then(|mut table| table.set(slot, fd))
        .map_err(|e| LoadError::Map(name, e))
}

/// Under the staging lock, verify the candidate while the current recorder
/// still drains the rings. A rejected program cannot affect any active hook.
pub fn stage(dir: &Path, object: &[u8], dispatcher: &[u8], marker: &str) -> Result<(), LoadError> {
    if fingerprint(dir, object, dispatcher)? != marker {
        return Err(LoadError::Live("pins changed before staging"));
    }
    switch::stage(&mut active(dir)?, object_id(object), |control, slot| {
        let dir = control.dir;
        let mut loaded = Loaded::new(object, Some(dir), true, |_| Ok(()))?;
        if !loaded.reads_files {
            return Err(LoadError::Live("cannot resolve privacy offsets"));
        }
        for (name, function, optional, _) in hooks() {
            if optional {
                if !has_table(dir, name)? {
                    continue;
                }
                if !available(&loaded, name) {
                    return Err(LoadError::Live("cannot resolve installed optional hook"));
                }
            }
            let (target, _) = load_target(&mut loaded, name, function)?;
            put(dir, name, slot.index(), target)?;
        }
        Ok(())
    })?;
    Ok(())
}

/// With both locks held, change only the selector. The old targets stay
/// callable for in-flight events and for an immediate rollback.
pub fn activate(dir: &Path, id: u64) -> Result<(), LoadError> {
    switch::activate(&mut active(dir)?, id)
}
