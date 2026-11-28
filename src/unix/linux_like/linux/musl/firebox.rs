//! ABI definitions shared by the two Firebox Linux musl targets.

use crate::prelude::*;

pub type wchar_t = c_int;
pub type stat64 = stat;
pub type fexcept_t = c_ulong;
pub type greg_t = c_ulong;
pub type gregset_t = [greg_t; 32];
pub type fpregset_t = __riscv_mc_fp_state;

pub const SIG_HOLD: crate::sighandler_t = 2;
pub const MINSIGSTKSZ: size_t = 2048;
pub const SIGSTKSZ: size_t = 8192;

s! {
    pub struct stat {
        pub st_dev: crate::dev_t,
        pub st_ino: crate::ino_t,
        pub st_mode: crate::mode_t,
        pub st_nlink: crate::nlink_t,
        pub st_uid: crate::uid_t,
        pub st_gid: crate::gid_t,
        pub st_rdev: crate::dev_t,
        __pad: Padding<c_ulonglong>,
        pub st_size: crate::off_t,
        pub st_blksize: crate::blksize_t,
        __pad2: Padding<c_int>,
        pub st_blocks: crate::blkcnt_t,
        pub st_atime: crate::time_t,
        pub st_atime_nsec: c_long,
        #[cfg(target_pointer_width = "32")]
        __atime_pad: Padding<u32>,
        pub st_mtime: crate::time_t,
        pub st_mtime_nsec: c_long,
        #[cfg(target_pointer_width = "32")]
        __mtime_pad: Padding<u32>,
        pub st_ctime: crate::time_t,
        pub st_ctime_nsec: c_long,
        #[cfg(target_pointer_width = "32")]
        __ctime_pad: Padding<u32>,
        __unused: Padding<[c_uint; 2]>,
    }

    pub struct ipc_perm {
        pub __key: crate::key_t,
        pub uid: crate::uid_t,
        pub gid: crate::gid_t,
        pub cuid: crate::uid_t,
        pub cgid: crate::gid_t,
        pub mode: crate::mode_t,
        pub __seq: c_int,
        __pad: Padding<[c_long; 2]>,
    }

    pub struct stack_t {
        pub ss_sp: *mut c_void,
        pub ss_flags: c_int,
        pub ss_size: size_t,
    }

    #[repr(align(8))]
    pub struct clone_args {
        pub flags: c_ulonglong,
        pub pidfd: c_ulonglong,
        pub child_tid: c_ulonglong,
        pub parent_tid: c_ulonglong,
        pub exit_signal: c_ulonglong,
        pub stack: c_ulonglong,
        pub stack_size: c_ulonglong,
        pub tls: c_ulonglong,
        pub set_tid: c_ulonglong,
        pub set_tid_size: c_ulonglong,
        pub cgroup: c_ulonglong,
    }

    // musl's generic fenv stores one word. Wasm exposes no FP exception flags.
    pub struct fenv_t {
        __cw: c_ulong,
    }
}

s_no_extra_traits! {
    pub struct ucontext_t {
        pub __uc_flags: c_ulong,
        pub uc_link: *mut ucontext_t,
        pub uc_stack: stack_t,
        pub uc_sigmask: crate::sigset_t,
        pub uc_mcontext: mcontext_t,
    }

    pub struct mcontext_t {
        pub __gregs: gregset_t,
        pub __fpregs: fpregset_t,
    }

    pub struct sigcontext {
        pub gregs: gregset_t,
        pub fpregs: fpregset_t,
    }

    pub union __riscv_mc_fp_state {
        pub __f: __riscv_mc_f_ext_state,
        pub __d: __riscv_mc_d_ext_state,
        pub __q: __riscv_mc_q_ext_state,
    }

    pub struct __riscv_mc_f_ext_state {
        pub __f: [c_uint; 32],
        pub __fcsr: c_uint,
    }

    pub struct __riscv_mc_d_ext_state {
        pub __f: [c_ulonglong; 32],
        pub __fcsr: c_uint,
    }

    #[repr(align(16))]
    pub struct __riscv_mc_q_ext_state {
        pub __f: [c_ulonglong; 64],
        pub __fcsr: c_uint,
        pub __reserved: [c_uint; 3],
    }

    // Clang's WebAssembly long double has size and alignment 16.
    #[repr(align(16))]
    pub struct max_align_t {
        __value: [u8; 32],
    }
}
