//! End-to-end smoke test for an isolated x86-64 Linux guest. The object
//! counts only this thread's getpid calls. Its only event is a fixed word.

use aya::Btf;
use aya::maps::{MapError, PerCpuArray};
use aya_obj::btf::BtfKind;
use rsl_ebpf::btf::Field;
use rsl_ebpf::globals::Globals;
use rsl_ebpf::image::Image;
use rsl_ebpf::inspect::{Observer, probe_missed};
use rsl_ebpf::loader::{ProgramTable, RingMap, counter, take};
use rsl_ebpf::mapping::Array;
use rsl_ebpf::program::Hook;
use rsl_ebpf::ring::{Reader, Wakeup, pending, wait};
use rsl_ebpf::switch::{self, Control, Slot};
use std::error::Error;
use std::os::fd::AsFd;
use std::time::Duration;

const COOKIE: u64 = 0x1234_5678_9abc_def0;
const CALLS: u64 = 32;
const GETPID: Hook<'static> = Hook::TracePoint {
    category: "syscalls",
    event: "sys_enter_getpid",
};

struct Dispatch {
    active: aya::maps::Array<aya::maps::MapData, u64>,
    targets: ProgramTable,
}

impl Control for Dispatch {
    type Error = Box<dyn Error>;

    fn read(&self, index: u32) -> Result<u64, Self::Error> {
        Ok(self.active.get(&index, 0)?)
    }

    fn write(&mut self, index: u32, value: u64) -> Result<(), Self::Error> {
        Ok(self.active.set(index, value, 0)?)
    }

    fn fingerprint(&self, slot: Slot) -> Result<u64, Self::Error> {
        Ok(self.targets.program_id(slot.index())?.into())
    }
}

fn check_switch(
    object: &mut aya::Ebpf,
    targets: ProgramTable,
    reader: &mut Reader,
    word: Field<u64>,
) -> Result<(), Box<dyn Error>> {
    let mut control = Dispatch {
        active: take(object, "ACTIVE")?,
        targets,
    };
    switch::initialize(&mut control, 1)?;
    let _link = GETPID.install(object, "dispatch")?;
    let next = object.program_mut("alternate").ok_or("missing alternate")?;
    GETPID.load(next)?;
    let mut expect = |cookie: u64| -> Result<(), Box<dyn Error>> {
        // SAFETY: getpid has no arguments.
        unsafe { libc::syscall(libc::SYS_getpid) };
        let record = reader.read()?.ok_or("tail call produced no record")?;
        assert_eq!(word.read(record.data())?, cookie);
        record.consume();
        assert!(reader.read()?.is_none());
        reader.publish();
        Ok(())
    };
    expect(COOKIE)?;

    // Interrupt staging after a successful target write. The dispatcher
    // must keep using the old slot until a complete install is sealed.
    let failed = switch::stage(&mut control, 2, |control, slot| {
        control.targets.set(slot.index(), next.fd()?)?;
        Err("interrupted".into())
    });
    assert_eq!(failed.unwrap_err().to_string(), "interrupted");
    assert!(switch::activate(&mut control, 2).is_err());
    assert_eq!(switch::current(&control)?, 1);
    expect(COOKIE)?;
    switch::stage(&mut control, 2, |control, slot| {
        Ok(control.targets.set(slot.index(), next.fd()?)?)
    })?;
    expect(COOKIE)?;
    switch::activate(&mut control, 2)?;
    assert_eq!(switch::current(&control)?, 2);
    expect(COOKIE + 1)?;
    switch::activate(&mut control, 1)?;
    assert_eq!(switch::current(&control)?, 1);
    expect(COOKIE)?;
    println!("live dispatch survived interrupted staging, activation and rollback");
    Ok(())
}

fn check_array(object: &mut aya::Ebpf) -> Result<(), Box<dyn Error>> {
    let Some(aya::maps::Map::Array(data)) = object.map("SCRATCH") else {
        return Err("missing test array".into());
    };
    assert!(Array::from_map(data, 3, 4).is_err());
    assert!(Array::from_map(data, 4, 8).is_err());
    let pages = Array::from_map(data, 4, 4)?;
    assert!(pages.read_only(4, 0..4).is_err());
    assert!(pages.read_only(1, 0..5).is_err());
    let mut words: aya::maps::Array<_, u32> = take(object, "SCRATCH")?;
    words.set(1, 11, 0)?;
    words.set(2, 22, 0)?;
    let slot = pages.read_write(2, 0..4)?;

    // SAFETY: One aligned u32 in an inert map, accessed sequentially by
    // this thread alone. Four-byte elements have an eight-byte stride.
    unsafe {
        let word = slot.as_ptr().cast::<u32>();
        assert_eq!(word.read_volatile(), 22);
        word.write_volatile(33);
    }
    assert_eq!(words.get(&1, 0)?, 11);
    assert_eq!(words.get(&2, 0)?, 33);
    println!("mmapable array passed layout, bounds and stride checks");
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os().nth(1).ok_or("expected pulse.o")?;
    let bytes = std::fs::read(path)?;
    let image = Image::parse(&bytes)?;
    let word = image
        .btf()?
        .ok_or("no event BTF")?
        .unique_struct("pulse_event")?
        .member("cookie")?
        .integer::<u64>()?;
    let btf = Btf::from_sys_fs()?;
    let mut globals = Globals::default();

    // SAFETY: gettid has no arguments.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    globals.set("OWNER", tid)?;
    globals.set("NUMBER", libc::SYS_getpid as u32)?;
    globals.set("COOKIE", COOKIE)?;
    let mut object = image.bind(&globals)?.btf(Some(&btf)).load()?;
    check_array(&mut object)?;
    let counts: PerCpuArray<_, u64> = take(&mut object, "CALLS")?;
    let events: RingMap = take(&mut object, "PULSES")?;
    let wake = Wakeup::new(events.as_fd())?;
    let mut table: ProgramTable = take(&mut object, "TARGETS")?;

    // SAFETY: This new, private map has no other readers.
    let mut reader = unsafe { events.reader()? };
    let pins = tempfile::Builder::new()
        .prefix("pulse-")
        .tempdir_in("/sys/fs/bpf")?;

    // Some kernels keep only the common syscall implementation in BTF.
    let function = ["__x64_sys_getpid", "__do_sys_getpid"]
        .into_iter()
        .find(|name| btf.id_by_type_name_kind(name, BtfKind::Func).is_ok())
        .ok_or("no typed getpid function")?;
    for (name, hook) in [
        ("at_trace", GETPID),
        ("at_raw", Hook::RawTracePoint("sys_enter")),
        ("at_btf", Hook::BtfTracePoint("sys_enter", &btf)),
        ("at_entry", Hook::FEntry(function, &btf)),
        ("at_exit", Hook::FExit(function, &btf)),
        ("at_probe", Hook::KProbe(function)),
        ("at_return", Hook::KRetProbe(function)),
    ] {
        let link = hook.install(&mut object, name)?.into_fd()?;
        let pin = pins.path().join(name);
        let id = link.info()?.program_id();
        let pinned = link.pin(&pin)?;
        let observer = Observer::from_link(&pin)?;
        assert_eq!(observer.stats()?.id, id);
        if name == "at_trace" {
            assert!(matches!(table.program_id(0), Err(MapError::KeyNotFound)));
            assert!(matches!(
                table.program_id(2),
                Err(MapError::OutOfBounds { .. })
            ));
            table.set(0, object.program(name).unwrap().fd()?)?;
            assert_eq!(table.program_id(0)?, id);
        }
        let before = counter(&counts, 0)?;
        for _ in 0..CALLS {
            // SAFETY: getpid has no arguments.
            unsafe { libc::syscall(libc::SYS_getpid) };
        }
        if name == "at_return" {
            assert!(probe_missed(&pin, id)?.is_none_or(|misses| misses == 0));
            assert_eq!(probe_missed(&pin, 0)?, None);
        } else {
            assert_eq!(probe_missed(&pin, id)?, None);
        }
        drop(pinned.unpin()?);
        assert!(!pin.exists());
        assert_eq!(counter(&counts, 0)? - before, CALLS, "{name}");
        let [ready] = wait([Some(wake.as_fd())], Duration::from_secs(1))?;
        assert!(ready && wake.acknowledge()?, "{name} failed to wake");
        assert!(pending(&events)?);
        for _ in 0..CALLS {
            let record = reader.read()?.ok_or("missing pulse")?;
            assert_eq!(word.read(record.data())?, COOKIE);
            record.consume();
        }
        assert!(reader.read()?.is_none());
        assert!(pending(&events)?);
        reader.rewind();
        assert_eq!(reader.read()?.unwrap().position(), reader.published());
        let mut replayed = 0;
        while let Some(record) = reader.read()? {
            assert_eq!(word.read(record.data())?, COOKIE);
            record.consume();
            replayed += 1;
        }
        assert_eq!(replayed, CALLS);
        reader.publish();
        assert!(!pending(&events)?);
        println!("{name} {CALLS} events, replayed and acknowledged");
    }
    check_switch(&mut object, table, &mut reader, word)?;
    Ok(())
}
