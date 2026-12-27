//! The fixed object reads. Widths alone are insufficient for pointers,
//! wrapper structs, arrays and the two adjacent winsize members.

use rsl_ebpf::btf::{Error, Member, Type};
use rsl_ebpf::layout::{Binding, Resolver};

use super::{BtfError, Layout};

#[derive(Debug, thiserror::Error)]
enum Problem {
    #[error(transparent)]
    Btf(#[from] Error),
    #[error("expected {0}")]
    Expected(&'static str),
    #[error("zero disables this group")]
    Sentinel,
}

fn structure(ty: Type<'_>, name: &'static str) -> Result<(), Problem> {
    if ty
        .aggregate()
        .is_some_and(|s| !s.is_union() && s.name() == name.as_bytes())
    {
        Ok(())
    } else {
        Err(Problem::Expected(name))
    }
}

fn validate(global: &str, m: Member<'_>) -> Result<(), Problem> {
    let pointer = |name| structure(m.ty().pointee()?, name);
    if matches!(global, "OFF_TASK_FILES" | "OFF_SB_DEV") && m.byte_offset()? == 0 {
        return Err(Problem::Sentinel);
    }
    match global {
        "OFF_TTY_INDEX" | "OFF_TASK_TGID" | "OFF_TASK_PID" | "OFF_TASK_EXIT_CODE"
        | "OFF_SIG_EXIT_CODE" | "OFF_UPID_NR" => m.integer::<i32>().map(drop)?,
        "OFF_TERMIOS_LFLAG" | "OFF_TASK_FLAGS" | "OFF_SIG_FLAGS" | "OFF_FDT_MAX"
        | "OFF_FILE_FLAGS" | "OFF_PIPE_HEAD" | "OFF_PIPE_TAIL" | "OFF_PIPE_RING"
        | "OFF_PBUF_OFFSET" | "OFF_PBUF_LEN" | "OFF_SB_DEV" | "OFF_INODE_GEN" => {
            m.integer::<u32>()?;
        }
        "OFF_TASK_START_BOOTTIME"
        | "OFF_MM_ARG_START"
        | "OFF_MM_ARG_END"
        | "OFF_INODE_INO"
        | "OFF_SB_MAGIC" => {
            m.integer::<u64>()?;
        }
        "OFF_FILE_POS" | "OFF_INODE_SIZE" => {
            m.integer::<i64>()?;
        }
        "OFF_INODE_MODE" => {
            m.integer::<u16>()?;
        }
        "OFF_TTY_DRIVER" => pointer("tty_driver")?,
        "OFF_TTY_LINK" | "OFF_SIG_TTY" | "OFF_TFP_TTY" => pointer("tty_struct")?,
        "OFF_TASK_REAL_PARENT" | "OFF_TASK_GROUP_LEADER" => pointer("task_struct")?,
        "OFF_TASK_MM" => pointer("mm_struct")?,
        "OFF_MM_EXE_FILE" => pointer("file")?,
        "OFF_TASK_SIGNAL" => pointer("signal_struct")?,
        "OFF_TASK_REAL_CRED" => pointer("cred")?,
        "OFF_TASK_FILES" => pointer("files_struct")?,
        "OFF_FILES_FDT" => pointer("fdtable")?,
        "OFF_FDT_FD" => structure(m.ty().pointee()?.pointee()?, "file")?,
        "OFF_FILE_INODE" | "OFF_DENTRY_INODE" => pointer("inode")?,
        "OFF_INODE_SB" => pointer("super_block")?,
        "OFF_TASK_SPLICE_PIPE" => pointer("pipe_inode_info")?,
        "OFF_PIPE_BUFS" => pointer("pipe_buffer")?,
        "OFF_PBUF_PAGE" => pointer("page")?,
        "OFF_FILE_PRIVATE" => {
            if !m.ty().pointee()?.is_void() {
                return Err(Problem::Expected("void *"));
            }
        }
        "OFF_TTY_TERMIOS" => {
            structure(m.ty(), "ktermios")?;
            m.member("c_lflag")?.integer::<u32>()?;
        }
        "OFF_TTY_WINSIZE" => {
            structure(m.ty(), "winsize")?;
            let offset = m.byte_offset()?;
            let rows = m.member("ws_row")?.integer::<u16>()?;
            let columns = m.member("ws_col")?.integer::<u16>()?;
            if rows.byte_offset() != offset || Some(columns.byte_offset()) != offset.checked_add(2)
            {
                return Err(Problem::Expected("ws_row and ws_col at bytes 0 and 2"));
            }
        }
        "OFF_CRED_UID" | "OFF_CRED_GID" | "OFF_INODE_UID" => {
            if !m
                .aggregate()
                .is_some_and(|s| !s.is_union() && s.size_bytes() == 4)
                || m.member("val")?.integer::<u32>()?.byte_offset() != m.byte_offset()?
            {
                return Err(Problem::Expected(
                    "a four-byte ID wrapper with val at byte 0",
                ));
            }
        }
        "OFF_TASK_COMM" => {
            let (ty, n) = m.ty().array()?;
            if n != 16 || !(ty.is_integer::<u8>() || ty.is_integer::<i8>()) {
                return Err(Problem::Expected("16 one-byte integers"));
            }
        }
        "OFF_SIG_PIDS" => {
            let (ty, n) = m.ty().array()?;
            structure(ty.pointee()?, "pid")?;
            if n < 4 {
                return Err(Problem::Expected("at least four PID pointers"));
            }
        }
        "OFF_PID_NUMBERS" => {
            let (ty, n) = m.ty().array()?;
            structure(ty, "upid")?;
            if n > 1 {
                return Err(Problem::Expected("upid[] or upid[1]"));
            }
        }

        // Widths and named enum constants are checked by read_globals.
        "OFF_DRV_TYPE" | "OFF_DRV_SUBTYPE" | "OFF_TASK_EXEC_ID" => {}
        _ => return Err(Problem::Expected("a known object read")),
    }
    Ok(())
}

pub(in crate::loader) fn offsets<const N: usize>(
    resolver: &mut Resolver<'_, 'static>,
    fields: [Binding<'static>; N],
) -> Result<[(&'static str, u32); N], BtfError> {
    resolver.checked(fields, validate).map_err(|issue| {
        let (global, ty, field) = issue.binding;
        let message = format!("resolving {global} from {ty}.{field}");
        match issue.cause {
            Problem::Btf(e) => Layout(message, Some(e)),
            why => Layout(format!("{message}, {why}"), None),
        }
    })
}
