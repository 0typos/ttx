//! The declarations the fixed reads can encounter. These are positions, never addresses.

use rsl_ebpf::btf::{Aggregate, Error, Field, Integer, Member, Type};

use super::Problem::{self, Expected};

/// The driver changed from a signed short to a named, unsigned enum.
#[derive(Clone, Copy, Debug)]
pub enum Driver {
    Short(Field<i16>),
    Enum(Field<u32>),
}

impl Driver {
    pub fn byte_offset(self) -> u32 {
        match self {
            Self::Short(field) => field.byte_offset(),
            Self::Enum(field) => field.byte_offset(),
        }
    }

    /// Preserve signed shorts and every unsigned enum value, even unnamed ones.
    pub fn read(self, driver: &[u8]) -> Result<i64, Error> {
        match self {
            Self::Short(f) => f.read(driver).map(i64::from),
            Self::Enum(f) => f.read(driver).map(i64::from),
        }
    }
}

/// The exec counter widened independently of the tty driver fields.
#[derive(Clone, Copy, Debug)]
pub enum ExecId {
    U32(Field<u32>),
    U64(Field<u64>),
}

impl ExecId {
    pub fn byte_offset(self) -> u32 {
        match self {
            Self::U32(f) => f.byte_offset(),
            Self::U64(f) => f.byte_offset(),
        }
    }

    pub fn read(self, task: &[u8]) -> Result<u64, Error> {
        match self {
            Self::U32(f) => f.read(task).map(u64::from),
            Self::U64(f) => f.read(task),
        }
    }
}

/// A checked pointer slot. The pointee belongs to a different object.
#[derive(Clone, Copy, Debug)]
pub struct Pointer(u32);

impl Pointer {
    pub fn byte_offset(self) -> u32 {
        self.0
    }
}

/// The declared length is metadata. Zero is possible for a flexible trailing array.
#[derive(Clone, Copy, Debug)]
pub struct Array {
    offset: u32,
    pub count: u32,
}

impl Array {
    pub fn byte_offset(self) -> u32 {
        self.offset
    }
}

/// Both offsets are relative to the original tty.
#[derive(Clone, Copy, Debug)]
pub struct Termios {
    offset: u32,
    pub flags: Field<u32>,
}

impl Termios {
    pub fn byte_offset(self) -> u32 {
        self.offset
    }
}

/// The collector reads these as one pair at the start of winsize.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    pub rows: Field<u16>,
    pub columns: Field<u16>,
}

impl Window {
    pub fn byte_offset(self) -> u32 {
        self.rows.byte_offset()
    }
}

pub(super) fn integer<T: Integer>(m: Member<'_>) -> Result<Field<T>, Problem> {
    Ok(m.integer()?)
}

pub(super) fn exec_counter(m: Member<'_>) -> Result<ExecId, Problem> {
    if m.ty().is_integer::<u32>() {
        Ok(ExecId::U32(m.integer()?))
    } else {
        Ok(ExecId::U64(m.integer()?))
    }
}

pub(super) fn driver(name: &'static str) -> impl Fn(Member<'_>) -> Result<Driver, Problem> {
    move |m| match m.enumeration() {
        None => Ok(Driver::Short(m.integer()?)),
        Some(e) if e.name() == name.as_bytes() => Ok(Driver::Enum(m.enum_repr()?)),
        Some(_) => Err(Expected(name)),
    }
}

fn structure<'a>(ty: Type<'a>, name: &'static str) -> Result<Aggregate<'a>, Problem> {
    ty.aggregate()
        .filter(|s| !s.is_union() && s.name() == name.as_bytes())
        .ok_or(Expected(name))
}

pub(super) fn pointer(name: &'static str) -> impl Fn(Member<'_>) -> Result<Pointer, Problem> {
    move |m| {
        structure(m.ty().pointee()?, name)?;
        Ok(Pointer(m.byte_offset()?))
    }
}

pub(super) fn file_table(m: Member<'_>) -> Result<Pointer, Problem> {
    structure(m.ty().pointee()?.pointee()?, "file")?;
    Ok(Pointer(m.byte_offset()?))
}

pub(super) fn opaque(m: Member<'_>) -> Result<Pointer, Problem> {
    if !m.ty().pointee()?.is_void() {
        return Err(Expected("void *"));
    }
    Ok(Pointer(m.byte_offset()?))
}

pub(super) fn termios(m: Member<'_>) -> Result<Termios, Problem> {
    structure(m.ty(), "ktermios")?;
    Ok(Termios {
        offset: m.byte_offset()?,
        flags: m.member("c_lflag")?.integer()?,
    })
}

pub(super) fn window(m: Member<'_>) -> Result<Window, Problem> {
    structure(m.ty(), "winsize")?;
    let offset = m.byte_offset()?;
    let rows = m.member("ws_row")?.integer()?;
    let columns = m.member("ws_col")?.integer()?;
    if rows.byte_offset() != offset || columns.byte_offset() != offset + 2 {
        return Err(Expected("ws_row and ws_col at bytes 0 and 2"));
    }
    Ok(Window { rows, columns })
}

pub(super) fn id(m: Member<'_>) -> Result<Field<u32>, Problem> {
    if !m
        .aggregate()
        .is_some_and(|s| !s.is_union() && s.size_bytes() == 4)
    {
        return Err(Expected("a four-byte ID wrapper"));
    }
    let value = m.member("val")?.integer()?;
    if value.byte_offset() != m.byte_offset()? {
        return Err(Expected("val at byte 0"));
    }
    Ok(value)
}

pub(super) fn comm(m: Member<'_>) -> Result<Array, Problem> {
    let (ty, count) = m.ty().array()?;
    if count != 16 || !(ty.is_integer::<u8>() || ty.is_integer::<i8>()) {
        return Err(Expected("16 one-byte integers"));
    }
    Ok(Array {
        offset: m.byte_offset()?,
        count,
    })
}

pub(super) fn pids(m: Member<'_>) -> Result<Array, Problem> {
    let (ty, count) = m.ty().array()?;
    structure(ty.pointee()?, "pid")?;
    if count < 4 {
        return Err(Expected("at least four pid pointers"));
    }
    Ok(Array {
        offset: m.byte_offset()?,
        count,
    })
}

pub(super) fn numbers(m: Member<'_>) -> Result<Array, Problem> {
    let (ty, count) = m.ty().array()?;
    structure(ty, "upid")?;
    if count > 1 {
        return Err(Expected("upid[] or upid[1]"));
    }
    Ok(Array {
        offset: m.byte_offset()?,
        count,
    })
}
