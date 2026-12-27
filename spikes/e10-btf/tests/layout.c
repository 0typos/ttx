/* Synthetic metadata only. Force definitions for every type reached by a pointer. */
typedef unsigned int u32;
typedef unsigned long long u64;

struct winsize { unsigned short ws_row, ws_col, ws_xpixel, ws_ypixel; };
struct ktermios { u32 padding, c_lflag; };
enum tty_driver_type { TTY_DRIVER_TYPE_PTY = 4 };
enum tty_driver_subtype { PTY_TYPE_MASTER = 1, PTY_TYPE_SLAVE = 2 };
struct tty_driver {
    enum tty_driver_type type;
    enum tty_driver_subtype subtype;
} driver;

struct tty_struct {
    int index;
    struct tty_driver *driver;
    struct tty_struct *link;
    struct ktermios termios;
    struct winsize winsize;
} tty;

struct task_struct {
    int pid, tgid, exit_code;
    u32 flags;
    struct task_struct *real_parent, *group_leader;
    u64 start_boottime;
    struct mm_struct *mm;
    struct signal_struct *signal;
    char comm[16];
    u64 self_exec_id;
    const struct cred *real_cred;
    struct files_struct *files;
    struct pipe_inode_info *splice_pipe;
} task;

struct mm_struct {
    union {
        struct { u64 arg_start, arg_end; };
    };
    struct file *exe_file;
} mm;
typedef struct { u32 val; } kuid_t;
typedef struct { u32 val; } kgid_t;
struct cred { kuid_t uid; kgid_t gid; } cred;
struct signal_struct {
    u32 flags;
    int group_exit_code;
    struct pid *pids[4];
    struct tty_struct *tty;
} signal;
struct upid { int nr; };
struct pid { u64 level; struct upid numbers[]; } pid;

struct files_struct { struct fdtable *fdt; } files;
struct fdtable { u32 max_fds; struct file **fd; } fdt;
struct file {
    struct inode *f_inode;
    u32 f_flags;
    long long f_pos;
    void *private_data;
} file;
struct inode {
    unsigned short i_mode;
    struct super_block *i_sb;
    u64 i_ino;
    long long i_size;
    u32 i_generation;
    kuid_t i_uid;
} inode;
struct super_block { u64 s_magic; u32 s_dev; } fs;
struct dentry { struct inode *d_inode; } dentry;
struct pipe_inode_info {
    union {
        struct { u32 head, tail; };
        u64 pair;
    };
    u32 ring_size;
    struct pipe_buffer *bufs;
} pipe;
struct page { u64 data; } page;
struct pipe_buffer { struct page *page; u32 offset, len; } buffer;
