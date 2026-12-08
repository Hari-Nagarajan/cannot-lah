#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Instruction {
    code: u16,
    jt: u8,
    jf: u8,
    value: u32,
}
const fn ins(code: u16, jt: u8, jf: u8, value: u32) -> Instruction {
    Instruction {
        code,
        jt,
        jf,
        value,
    }
}
const ALLOW: u32 = 0x7fff0000;
const EPERM: u32 = 0x00050001;
const KILL: u32 = 0x80000000;
const DENY: &[u32] = &[
    221, 281, // execve, execveat
    146, 145, 147, 151, 144, 143, 149, 152, 159, 91, // identity and capabilities
    97, 268, 40, 39, 41, 117, 280, // namespace, mount, ptrace, bpf
    105, 273, 106, 142, 104, 265, // modules, reboot, file handles
];
const EXTRA: &[u32] = &[
    425, 426, 427, 438, // io_uring and pidfd_getfd
];
#[derive(Clone, Copy)]
pub enum Profile {
    Parser,
    Gate,
    Session,
    Status,
    Stage,
}
impl Profile {
    pub(super) fn identity(self) -> (u32, bool) {
        match self {
            Self::Parser | Self::Gate => (60002, false),
            Self::Session => (60005, true),
            Self::Status => (60006, true),
            Self::Stage => (60007, true),
        }
    }
    pub(super) fn filter(self) -> Vec<Instruction> {
        let extra = if matches!(self, Self::Gate) {
            &[][..]
        } else {
            EXTRA
        };
        let start = 4 + (DENY.len() + extra.len()) * 2;
        let mut rules = vec![ins(6, 0, 0, ALLOW); start + 7];
        rules[0] = ins(0x20, 0, 0, 4);
        rules[1] = ins(0x15, 1, 0, 0xc00000b7); // AUDIT_ARCH_AARCH64
        rules[2] = ins(6, 0, 0, KILL);
        rules[3] = ins(0x20, 0, 0, 0);
        for (index, number) in DENY.iter().chain(extra).enumerate() {
            rules[4 + index * 2] = ins(0x15, 0, 1, *number);
            rules[5 + index * 2] = ins(6, 0, 0, EPERM);
        }

        rules[start] = ins(0x15, 0, 5, 198); // socket()
        rules[start + 1] = ins(0x20, 0, 0, 16); // address family
        rules[start + 2] = ins(0x15, 0, 1, 2); // AF_INET
        rules[start + 3] = ins(6, 0, 0, EPERM);
        rules[start + 4] = ins(0x15, 0, 1, 10); // AF_INET6
        rules[start + 5] = ins(6, 0, 0, EPERM);
        rules[start + 6] = ins(6, 0, 0, ALLOW);
        if self.identity().1 {
            rules[start + 2] = ins(0x15, 3, 0, 1); // mediators can only create AF_UNIX sockets
        }
        rules
    }
}
#[test]
fn filter_blocks_execution_and_ip_socket() {
    for profile in [
        Profile::Parser,
        Profile::Gate,
        Profile::Session,
        Profile::Status,
        Profile::Stage,
    ] {
        let rules = profile.filter();
        let run = |syscall: u32, family: u32| {
            let mut pc = 0;
            let mut value = 0;
            loop {
                let ins = rules[pc];
                pc += 1;
                match ins.code {
                    0x20 => {
                        value = match ins.value {
                            4 => 0xc00000b7,
                            16 => family,
                            _ => syscall,
                        }
                    }
                    0x15 => pc += if value == ins.value { ins.jt } else { ins.jf } as usize,
                    6 => break ins.value,
                    _ => panic!(),
                }
            }
        };
        assert_eq!(rules[2].value, KILL);
        for &nr in DENY {
            assert_eq!(run(nr, 0), EPERM)
        }
        for family in [2, 10] {
            assert_eq!(run(198, family), EPERM)
        }
        assert_eq!(run(198, 1), ALLOW);
        assert_eq!(
            run(198, 16),
            if matches!(profile, Profile::Gate | Profile::Parser) {
                ALLOW
            } else {
                EPERM
            }
        );
        assert_eq!(
            run(425, 0),
            if matches!(profile, Profile::Gate) {
                ALLOW
            } else {
                EPERM
            }
        );
    }
}
