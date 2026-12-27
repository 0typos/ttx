//! Resolve the kernel layout once, before loading any programs or creating pins.

use rsl_btf::{Btf, EnumValue, Enumeration, Field, Member, PointerSize};

use crate::BtfError;
use crate::BtfError::Layout;

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub(super) struct KernelBtf<'a>(Btf<'a>);

impl<'a> KernelBtf<'a> {
    pub(super) fn parse(raw: &'a [u8]) -> Result<Self, BtfError> {
        // The object is built for bpfel and reads kernel pointers as u64.
        let btf = Btf::parse(raw).map_err(|e| Layout("parsing kernel BTF".into(), Some(e)))?;
        if !raw.starts_with(&0xeb9fu16.to_le_bytes()) {
            return Err(Layout("expected little-endian kernel BTF".into(), None));
        }
        Ok(Self(btf.with_pointer_size(PointerSize::Bits64)))
    }

    fn member(&self, ty: &str, field: &str) -> Result<Member<'_>, BtfError> {
        self.0
            .unique_struct(ty)
            .and_then(|s| s.member(field))
            .map_err(|e| Layout(format!("resolving {ty}.{field}"), Some(e)))
    }

    pub(super) fn member_offset(&self, ty: &str, field: &str) -> Result<u32, BtfError> {
        self.member(ty, field)?
            .byte_offset()
            .map_err(|e| Layout(format!("finding the byte offset of {ty}.{field}"), Some(e)))
    }

    pub(super) fn struct_size(&self, ty: &str) -> Result<u32, BtfError> {
        self.0
            .unique_struct(ty)
            .map(|s| s.size_bytes())
            .map_err(|e| Layout(format!("finding the size of {ty}"), Some(e)))
    }

    /// Only signed shorts use the historical macro values. An enum must
    /// provide its own constants, even when another enum has the same name.
    fn driver_enum(&self, field: &str, name: &str) -> Result<Option<Enumeration<'_>>, BtfError> {
        let member = self.member("tty_driver", field)?;
        let invalid = |cause| {
            Layout(
                format!("tty_driver.{field}: expected a short or unsigned 32-bit enum {name}"),
                cause,
            )
        };
        match member.enumeration() {
            None => {
                member.integer::<i16>().map_err(|e| invalid(Some(e)))?;
                Ok(None)
            }
            Some(e) if e.name() == name.as_bytes() => {
                member.enum_repr::<u32>().map_err(|e| invalid(Some(e)))?;
                Ok(Some(e))
            }
            Some(_) => Err(invalid(None)),
        }
    }

    pub(super) fn read_globals(&self) -> Result<[(&'static str, u32); 6], BtfError> {
        fn width<T>(_: Field<T>) -> u32 {
            size_of::<T>() as u32
        }

        let id = self.member("task_struct", "self_exec_id")?;
        let exec_size = if id.ty().is_integer::<u32>() {
            id.integer::<u32>().map(width)
        } else {
            id.integer::<u64>().map(width)
        }
        .map_err(|e| {
            Layout(
                "task_struct.self_exec_id: expected u32 or u64".into(),
                Some(e),
            )
        })?;
        let (type_size, pty) = match self.driver_enum("type", "tty_driver_type")? {
            None => (2, 4),
            Some(e) => (e.size_bytes(), code(e, "TTY_DRIVER_TYPE_PTY")?),
        };
        let (subtype_size, master, slave) =
            match self.driver_enum("subtype", "tty_driver_subtype")? {
                None => (2, 1, 2),
                Some(e) => (
                    e.size_bytes(),
                    code(e, "PTY_TYPE_MASTER")?,
                    code(e, "PTY_TYPE_SLAVE")?,
                ),
            };
        if master == slave {
            return Err(Layout(
                "tty_driver.subtype: identical PTY master and slave codes".into(),
                None,
            ));
        }
        Ok([
            ("TASK_EXEC_ID_SIZE", exec_size),
            ("DRV_TYPE_SIZE", type_size),
            ("DRV_SUBTYPE_SIZE", subtype_size),
            ("TTY_DRIVER_TYPE_PTY", pty),
            ("PTY_MASTER_CODE", master),
            ("PTY_SLAVE_CODE", slave),
        ])
    }
}

fn code(e: Enumeration<'_>, name: &str) -> Result<u32, BtfError> {
    let value = e
        .value(name)
        .map_err(|err| Layout(format!("resolving {name}"), Some(err)))?;
    if let EnumValue::Unsigned(value) = value
        && let Ok(code) = u32::try_from(value)
    {
        return Ok(code);
    }
    Err(Layout(
        format!("{name}: expected an unsigned 32-bit value"),
        None,
    ))
}
