//! Resolve the kernel layout once, before loading any programs or creating pins.

use rsl_ebpf::btf::{Btf, EnumValue, Enumeration, Field, Member, PointerSize};

use crate::BtfError;
use crate::BtfError::Layout;

mod fields;
pub(super) use fields::offsets;

#[cfg(test)]
mod tests;

use super::{OFFSETS, OWNER_OFFSETS, RULE_OFFSETS, SPLICE_OFFSETS, STDIO_OFFSETS};

type Words<const N: usize> = [(&'static str, u32); N];

/// Fixed field bindings of a capture object, independent of privileges,
/// a mounted bpffs, and the lifetime of the source BTF. Optional groups
/// retain their diagnostics and never return partial offsets.
#[derive(Debug)]
pub struct CaptureLayout {
    /// Mandatory tty and process offsets.
    pub required: Words<{ OFFSETS.len() }>,
    /// Widths and PTY constants for the three variable-width reads.
    pub reads: Words<6>,
    /// Descriptor, file, inode and superblock offsets.
    pub stdio: Result<Words<{ STDIO_OFFSETS.len() }>, BtfError>,
    /// Additional offsets for file rules. These require working stdio.
    pub rules: Result<Words<{ RULE_OFFSETS.len() }>, BtfError>,
    /// Fields for PTY ownership.
    pub owner: Result<Words<{ OWNER_OFFSETS.len() }>, BtfError>,
    /// Fixed splice offsets. Actual use also requires kernel address metadata.
    pub splice: Result<Words<{ SPLICE_OFFSETS.len() }>, BtfError>,
}

impl CaptureLayout {
    /// Inspect all 56 fields without loading or attaching a program.
    pub fn resolve(raw: &[u8]) -> Result<Self, BtfError> {
        KernelBtf::parse(raw)?.capture_layout()
    }
}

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

    pub(super) fn capture_layout(&self) -> Result<CaptureLayout, BtfError> {
        let mut types = rsl_ebpf::layout::Resolver::new(&self.0);
        let reads = self.read_globals()?;
        let required = offsets(&mut types, OFFSETS)?;
        let stdio = offsets(&mut types, STDIO_OFFSETS);
        let rules = if stdio.is_ok() {
            offsets(&mut types, RULE_OFFSETS)
        } else {
            Err(Layout(
                "file rules require the descriptor layout".into(),
                None,
            ))
        };
        Ok(CaptureLayout {
            required,
            reads,
            stdio,
            rules,
            owner: offsets(&mut types, OWNER_OFFSETS),
            splice: offsets(&mut types, SPLICE_OFFSETS),
        })
    }

    /// Byte offset within task_struct, including the checked displacement
    /// through its actual ioac member. Zero disables this optional counter.
    pub(super) fn write_counter(&self) -> Option<u32> {
        self.member("task_struct", "ioac")
            .ok()?
            .member("syscw")
            .ok()?
            .integer::<u64>()
            .ok()
            .map(|field| field.byte_offset())
    }

    pub(super) fn tty_file(&self) -> Option<[(&'static str, u32); 2]> {
        offsets(
            &mut rsl_ebpf::layout::Resolver::new(&self.0),
            [
                ("OFF_FILE_PRIVATE", "file", "private_data"),
                ("OFF_TFP_TTY", "tty_file_private", "tty"),
            ],
        )
        .ok()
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
