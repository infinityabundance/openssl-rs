//! Shared leaf: the `bio.h` constant set and the BIO ABI type names.
//!
//! These are declarations and numerics only -- no state, no allocation, no
//! `static`/`thread_local!`/`OnceLock`. The BIO *structure* and its vtable types
//! already live in [`crate::evp_leaf`] and are re-exported here so a consumer can
//! name every BIO type and constant through one leaf. `crate::runtime::bio`
//! re-exports this module, so the established `runtime::bio::BIO_*` paths resolve
//! unchanged. No new type is introduced, so no layout pin is required; the types
//! re-exported here are pinned in `evp_leaf`.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_int;

pub use crate::evp_leaf::{Bio, BioInfoCb, BioMethod, BioPollDescriptor, BioPollValue};

/// `BIO_TYPE_DESCRIPTOR`.
pub const BIO_TYPE_DESCRIPTOR: c_int = 0x0100;
/// `BIO_TYPE_FILTER`.
pub const BIO_TYPE_FILTER: c_int = 0x0200;
/// `BIO_TYPE_SOURCE_SINK`.
pub const BIO_TYPE_SOURCE_SINK: c_int = 0x0400;
/// `BIO_TYPE_NONE`.
pub const BIO_TYPE_NONE: c_int = 0;
/// `BIO_TYPE_START` — where custom method types begin.
pub const BIO_TYPE_START: c_int = 128;
/// `BIO_TYPE_MASK` — the largest value `BIO_get_new_index` will return.
pub const BIO_TYPE_MASK: c_int = 0xFF;

/// `BIO_TYPE_MEM`.
pub const BIO_TYPE_MEM: c_int = 1 | BIO_TYPE_SOURCE_SINK;
/// `BIO_TYPE_FILE`.
pub const BIO_TYPE_FILE: c_int = 2 | BIO_TYPE_SOURCE_SINK;
/// `BIO_TYPE_FD`.
pub const BIO_TYPE_FD: c_int = 4 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR;
/// `BIO_TYPE_SOCKET`.
pub const BIO_TYPE_SOCKET: c_int = 5 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR;
/// `BIO_TYPE_NULL`.
pub const BIO_TYPE_NULL: c_int = 6 | BIO_TYPE_SOURCE_SINK;
/// `BIO_TYPE_SSL`.
pub const BIO_TYPE_SSL: c_int = 7 | BIO_TYPE_FILTER;
/// `BIO_TYPE_MD`.
pub const BIO_TYPE_MD: c_int = 8 | BIO_TYPE_FILTER;
/// `BIO_TYPE_BUFFER`.
pub const BIO_TYPE_BUFFER: c_int = 9 | BIO_TYPE_FILTER;
/// `BIO_TYPE_CIPHER`.
pub const BIO_TYPE_CIPHER: c_int = 10 | BIO_TYPE_FILTER;
/// `BIO_TYPE_BASE64`.
pub const BIO_TYPE_BASE64: c_int = 11 | BIO_TYPE_FILTER;
/// `BIO_TYPE_CONNECT`.
pub const BIO_TYPE_CONNECT: c_int = 12 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR;
/// `BIO_TYPE_ACCEPT`.
pub const BIO_TYPE_ACCEPT: c_int = 13 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR;
/// `BIO_TYPE_NBIO_TEST`.
pub const BIO_TYPE_NBIO_TEST: c_int = 16 | BIO_TYPE_FILTER;
/// `BIO_TYPE_NULL_FILTER`.
pub const BIO_TYPE_NULL_FILTER: c_int = 17 | BIO_TYPE_FILTER;
/// `BIO_TYPE_BIO`.
pub const BIO_TYPE_BIO: c_int = 19 | BIO_TYPE_SOURCE_SINK;
/// `BIO_TYPE_LINEBUFFER`.
pub const BIO_TYPE_LINEBUFFER: c_int = 20 | BIO_TYPE_FILTER;
/// `BIO_TYPE_DGRAM`.
pub const BIO_TYPE_DGRAM: c_int = 21 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR;
/// `BIO_TYPE_ASN1`.
pub const BIO_TYPE_ASN1: c_int = 22 | BIO_TYPE_FILTER;
/// `BIO_TYPE_COMP`.
pub const BIO_TYPE_COMP: c_int = 23 | BIO_TYPE_FILTER;
/// `BIO_TYPE_CORE_TO_PROV`.
pub const BIO_TYPE_CORE_TO_PROV: c_int = 25 | BIO_TYPE_SOURCE_SINK;
/// `BIO_TYPE_DGRAM_PAIR`.
pub const BIO_TYPE_DGRAM_PAIR: c_int = 26 | BIO_TYPE_SOURCE_SINK;
/// `BIO_TYPE_DGRAM_MEM`.
pub const BIO_TYPE_DGRAM_MEM: c_int = 27 | BIO_TYPE_SOURCE_SINK;

/// `BIO_NOCLOSE`.
pub const BIO_NOCLOSE: c_int = 0x00;
/// `BIO_CLOSE`.
pub const BIO_CLOSE: c_int = 0x01;

/// `BIO_FLAGS_UPLINK_INTERNAL` — the internal flag that marks a BIO whose stdio
/// goes through a userland shim.
///
/// It is **0** in this build (`internal/cryptlib.h`, the `#else` of
/// `OPENSSL_USE_APPLINK`), which is why the authority's `bss_file.c` UPLINK
/// branches are all constant-false and not implemented
/// (`docs/BUILD_MATRIX.md`). The constant exists so the assignments the authority
/// still performs are reproduced rather than silently dropped.
pub const BIO_FLAGS_UPLINK_INTERNAL: c_int = 0;

/// `BIO_FLAGS_READ`.
pub const BIO_FLAGS_READ: c_int = 0x01;
/// `BIO_FLAGS_WRITE`.
pub const BIO_FLAGS_WRITE: c_int = 0x02;
/// `BIO_FLAGS_IO_SPECIAL`.
pub const BIO_FLAGS_IO_SPECIAL: c_int = 0x04;
/// `BIO_FLAGS_RWS`.
pub const BIO_FLAGS_RWS: c_int = BIO_FLAGS_READ | BIO_FLAGS_WRITE | BIO_FLAGS_IO_SPECIAL;
/// `BIO_FLAGS_SHOULD_RETRY`.
pub const BIO_FLAGS_SHOULD_RETRY: c_int = 0x08;
/// `BIO_FLAGS_BASE64_NO_NL`.
pub const BIO_FLAGS_BASE64_NO_NL: c_int = 0x100;
/// `BIO_FLAGS_MEM_RDONLY`.
pub const BIO_FLAGS_MEM_RDONLY: c_int = 0x200;
/// `BIO_FLAGS_NONCLEAR_RST`.
pub const BIO_FLAGS_NONCLEAR_RST: c_int = 0x400;
/// `BIO_FLAGS_IN_EOF`.
pub const BIO_FLAGS_IN_EOF: c_int = 0x800;
/// `BIO_FLAGS_DGRAM` — the flag a datagram BIO sets on its method data.
pub const BIO_FLAGS_DGRAM: c_int = 0x20;

// The kernel-TLS flags. `bio.h` reserves 0x1000..0x8000 for them and names them
// only in `include/internal/bio.h`, so they are internal contract: the record
// layer reads them through `BIO_get_ktls_send`/`BIO_get_ktls_recv`, which are
// public macros over the two *getter* controls below.
/// `BIO_FLAGS_KTLS_TX_CTRL_MSG` — a control message is about to be sent.
pub const BIO_FLAGS_KTLS_TX_CTRL_MSG: c_int = 0x1000;
/// `BIO_FLAGS_KTLS_RX` — the socket receives through kernel TLS.
pub const BIO_FLAGS_KTLS_RX: c_int = 0x2000;
/// `BIO_FLAGS_KTLS_TX` — the socket sends through kernel TLS.
pub const BIO_FLAGS_KTLS_TX: c_int = 0x4000;
/// `BIO_FLAGS_KTLS_TX_ZEROCOPY_SENDFILE` — the zerocopy sendfile path is armed.
pub const BIO_FLAGS_KTLS_TX_ZEROCOPY_SENDFILE: c_int = 0x8000;

/// `BIO_CTRL_RESET`.
pub const BIO_CTRL_RESET: c_int = 1;
/// `BIO_CTRL_EOF`.
pub const BIO_CTRL_EOF: c_int = 2;
/// `BIO_CTRL_INFO`.
pub const BIO_CTRL_INFO: c_int = 3;
/// `BIO_CTRL_SET`.
pub const BIO_CTRL_SET: c_int = 4;
/// `BIO_CTRL_GET`.
pub const BIO_CTRL_GET: c_int = 5;
/// `BIO_CTRL_PUSH`.
pub const BIO_CTRL_PUSH: c_int = 6;
/// `BIO_CTRL_POP`.
pub const BIO_CTRL_POP: c_int = 7;
/// `BIO_CTRL_GET_CLOSE`.
pub const BIO_CTRL_GET_CLOSE: c_int = 8;
/// `BIO_CTRL_SET_CLOSE`.
pub const BIO_CTRL_SET_CLOSE: c_int = 9;
/// `BIO_CTRL_PENDING`.
pub const BIO_CTRL_PENDING: c_int = 10;
/// `BIO_CTRL_FLUSH`.
pub const BIO_CTRL_FLUSH: c_int = 11;
/// `BIO_CTRL_DUP`.
pub const BIO_CTRL_DUP: c_int = 12;
/// `BIO_CTRL_WPENDING`.
pub const BIO_CTRL_WPENDING: c_int = 13;
/// `BIO_CTRL_SET_CALLBACK`.
pub const BIO_CTRL_SET_CALLBACK: c_int = 14;
/// `BIO_CTRL_GET_CALLBACK`.
pub const BIO_CTRL_GET_CALLBACK: c_int = 15;
/// `BIO_CTRL_PEEK`.
pub const BIO_CTRL_PEEK: c_int = 29;
/// `BIO_CTRL_SET_FILENAME`.
pub const BIO_CTRL_SET_FILENAME: c_int = 30;

/// `BIO_CTRL_DGRAM_CONNECT`.
pub const BIO_CTRL_DGRAM_CONNECT: c_int = 31;
/// `BIO_CTRL_DGRAM_SET_CONNECTED`.
pub const BIO_CTRL_DGRAM_SET_CONNECTED: c_int = 32;
/// `BIO_CTRL_DGRAM_SET_RECV_TIMEOUT`.
pub const BIO_CTRL_DGRAM_SET_RECV_TIMEOUT: c_int = 33;
/// `BIO_CTRL_DGRAM_GET_RECV_TIMEOUT`.
pub const BIO_CTRL_DGRAM_GET_RECV_TIMEOUT: c_int = 34;
/// `BIO_CTRL_DGRAM_SET_SEND_TIMEOUT`.
pub const BIO_CTRL_DGRAM_SET_SEND_TIMEOUT: c_int = 35;
/// `BIO_CTRL_DGRAM_GET_SEND_TIMEOUT`.
pub const BIO_CTRL_DGRAM_GET_SEND_TIMEOUT: c_int = 36;
/// `BIO_CTRL_DGRAM_GET_RECV_TIMER_EXP`.
pub const BIO_CTRL_DGRAM_GET_RECV_TIMER_EXP: c_int = 37;
/// `BIO_CTRL_DGRAM_GET_SEND_TIMER_EXP`.
pub const BIO_CTRL_DGRAM_GET_SEND_TIMER_EXP: c_int = 38;
/// `BIO_CTRL_DGRAM_MTU_DISCOVER`.
pub const BIO_CTRL_DGRAM_MTU_DISCOVER: c_int = 39;
/// `BIO_CTRL_DGRAM_QUERY_MTU`.
pub const BIO_CTRL_DGRAM_QUERY_MTU: c_int = 40;
/// `BIO_CTRL_DGRAM_GET_MTU`.
pub const BIO_CTRL_DGRAM_GET_MTU: c_int = 41;
/// `BIO_CTRL_DGRAM_SET_MTU`.
pub const BIO_CTRL_DGRAM_SET_MTU: c_int = 42;
/// `BIO_CTRL_DGRAM_MTU_EXCEEDED`.
pub const BIO_CTRL_DGRAM_MTU_EXCEEDED: c_int = 43;
/// `BIO_CTRL_DGRAM_SET_PEER`.
pub const BIO_CTRL_DGRAM_SET_PEER: c_int = 44;
/// `BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT`.
pub const BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT: c_int = 45;
/// `BIO_CTRL_DGRAM_GET_PEER`.
pub const BIO_CTRL_DGRAM_GET_PEER: c_int = 46;
/// `BIO_CTRL_DGRAM_GET_FALLBACK_MTU`.
pub const BIO_CTRL_DGRAM_GET_FALLBACK_MTU: c_int = 47;
/// `BIO_CTRL_DGRAM_SET_DONT_FRAG`.
pub const BIO_CTRL_DGRAM_SET_DONT_FRAG: c_int = 48;
/// `BIO_CTRL_DGRAM_GET_MTU_OVERHEAD`.
pub const BIO_CTRL_DGRAM_GET_MTU_OVERHEAD: c_int = 49;
/// `BIO_CTRL_DGRAM_SCTP_SET_IN_HANDSHAKE`.
pub const BIO_CTRL_DGRAM_SCTP_SET_IN_HANDSHAKE: c_int = 50;
/// `BIO_CTRL_DGRAM_SET_PEEK_MODE`.
pub const BIO_CTRL_DGRAM_SET_PEEK_MODE: c_int = 71;
/// `BIO_CTRL_GET_KTLS_SEND` — the getter behind the public `BIO_get_ktls_send`
/// macro. Public macros and method tables disagree about kernel TLS under
/// `no-ktls`: the header still names the control, but `BIO_get_ktls_send` itself
/// expands to `0` and no method answers the control.
pub const BIO_CTRL_GET_KTLS_SEND: c_int = 73;
/// `BIO_CTRL_SET_KTLS_TX_SEND_CTRL_MSG` — one of the three internal KTLS control
/// numbers the public header documents only in a comment, because the argument
/// type (`ktls_crypto_info_t`) is not public.
///
/// No method table in this build profile has a case for it: the authority was
/// configured `no-ktls`, so this and the three siblings below reach `default` and
/// answer 0. The numbers are declared because they are taken, and because a
/// profile with kernel TLS would need them.
pub const BIO_CTRL_SET_KTLS_TX_SEND_CTRL_MSG: c_int = 74;
/// `BIO_CTRL_CLEAR_KTLS_TX_CTRL_MSG`.
pub const BIO_CTRL_CLEAR_KTLS_TX_CTRL_MSG: c_int = 75;
/// `BIO_CTRL_GET_KTLS_RECV`.
pub const BIO_CTRL_GET_KTLS_RECV: c_int = 76;
/// `BIO_CTRL_SET_PREFIX`.
pub const BIO_CTRL_SET_PREFIX: c_int = 79;
/// `BIO_CTRL_SET_INDENT`.
pub const BIO_CTRL_SET_INDENT: c_int = 80;
/// `BIO_CTRL_GET_INDENT`.
pub const BIO_CTRL_GET_INDENT: c_int = 81;
/// `BIO_CTRL_DGRAM_GET_LOCAL_ADDR_CAP`.
pub const BIO_CTRL_DGRAM_GET_LOCAL_ADDR_CAP: c_int = 82;
/// `BIO_CTRL_DGRAM_GET_LOCAL_ADDR_ENABLE`.
pub const BIO_CTRL_DGRAM_GET_LOCAL_ADDR_ENABLE: c_int = 83;
/// `BIO_CTRL_DGRAM_SET_LOCAL_ADDR_ENABLE`.
pub const BIO_CTRL_DGRAM_SET_LOCAL_ADDR_ENABLE: c_int = 84;
/// `BIO_CTRL_DGRAM_GET_EFFECTIVE_CAPS`.
pub const BIO_CTRL_DGRAM_GET_EFFECTIVE_CAPS: c_int = 85;
/// `BIO_CTRL_DGRAM_GET_CAPS`.
pub const BIO_CTRL_DGRAM_GET_CAPS: c_int = 86;
/// `BIO_CTRL_DGRAM_SET_CAPS`.
pub const BIO_CTRL_DGRAM_SET_CAPS: c_int = 87;
/// `BIO_CTRL_DGRAM_GET_NO_TRUNC`.
pub const BIO_CTRL_DGRAM_GET_NO_TRUNC: c_int = 88;
/// `BIO_CTRL_DGRAM_SET_NO_TRUNC`.
pub const BIO_CTRL_DGRAM_SET_NO_TRUNC: c_int = 89;
/// `BIO_CTRL_GET_RPOLL_DESCRIPTOR`.
pub const BIO_CTRL_GET_RPOLL_DESCRIPTOR: c_int = 91;
/// `BIO_CTRL_GET_WPOLL_DESCRIPTOR`.
pub const BIO_CTRL_GET_WPOLL_DESCRIPTOR: c_int = 92;
/// `BIO_CTRL_DGRAM_DETECT_PEER_ADDR`.
pub const BIO_CTRL_DGRAM_DETECT_PEER_ADDR: c_int = 93;
/// `BIO_CTRL_SET_KTLS` — installs kernel-TLS keys on a socket. Internal: its
/// argument is the record layer's `ktls_crypto_info_t`. Not implemented in this
/// profile; see [`BIO_CTRL_SET_KTLS_TX_SEND_CTRL_MSG`].
pub const BIO_CTRL_SET_KTLS: c_int = 72;
/// `BIO_CTRL_SET_KTLS_TX_ZEROCOPY_SENDFILE` — internal, and enabled only where
/// the kernel headers provide `TLS_TX_ZEROCOPY_RO` (they do for this profile).
pub const BIO_CTRL_SET_KTLS_TX_ZEROCOPY_SENDFILE: c_int = 90;
/// `BIO_CTRL_DGRAM_SET0_LOCAL_ADDR`.
pub const BIO_CTRL_DGRAM_SET0_LOCAL_ADDR: c_int = 94;

/// `BIO_CB_FREE`.
pub const BIO_CB_FREE: c_int = 0x01;
/// `BIO_CB_READ`.
pub const BIO_CB_READ: c_int = 0x02;
/// `BIO_CB_WRITE`.
pub const BIO_CB_WRITE: c_int = 0x03;
/// `BIO_CB_PUTS`.
pub const BIO_CB_PUTS: c_int = 0x04;
/// `BIO_CB_GETS`.
pub const BIO_CB_GETS: c_int = 0x05;
/// `BIO_CB_CTRL`.
pub const BIO_CB_CTRL: c_int = 0x06;
/// `BIO_CB_RECVMMSG`.
pub const BIO_CB_RECVMMSG: c_int = 0x07;
/// `BIO_CB_SENDMMSG`.
pub const BIO_CB_SENDMMSG: c_int = 0x08;
/// `BIO_CB_RETURN`.
pub const BIO_CB_RETURN: c_int = 0x80;

/// `BIO_RR_SSL_X509_LOOKUP`.
pub const BIO_RR_SSL_X509_LOOKUP: c_int = 0x01;
/// `BIO_RR_CONNECT`.
pub const BIO_RR_CONNECT: c_int = 0x02;
/// `BIO_RR_ACCEPT`.
pub const BIO_RR_ACCEPT: c_int = 0x03;

// ---------------------------------------------------------------------------
// The control commands that carry an argument, from `bio.h`.
// ---------------------------------------------------------------------------

/// `BIO_C_SET_CONNECT`.
pub const BIO_C_SET_CONNECT: c_int = 100;
/// `BIO_C_DO_STATE_MACHINE`.
pub const BIO_C_DO_STATE_MACHINE: c_int = 101;
/// `BIO_C_SET_NBIO`.
pub const BIO_C_SET_NBIO: c_int = 102;
/// `BIO_C_SET_FD`.
pub const BIO_C_SET_FD: c_int = 104;
/// `BIO_C_GET_FD`.
pub const BIO_C_GET_FD: c_int = 105;
/// `BIO_C_SET_FILE_PTR`.
pub const BIO_C_SET_FILE_PTR: c_int = 106;
/// `BIO_C_GET_FILE_PTR`.
pub const BIO_C_GET_FILE_PTR: c_int = 107;
/// `BIO_C_SET_FILENAME`.
pub const BIO_C_SET_FILENAME: c_int = 108;
/// `BIO_C_SET_SSL`.
pub const BIO_C_SET_SSL: c_int = 109;
/// `BIO_C_GET_SSL`.
pub const BIO_C_GET_SSL: c_int = 110;
/// `BIO_C_SET_MD`.
pub const BIO_C_SET_MD: c_int = 111;
/// `BIO_C_GET_MD`.
pub const BIO_C_GET_MD: c_int = 112;
/// `BIO_C_GET_CIPHER_STATUS`.
pub const BIO_C_GET_CIPHER_STATUS: c_int = 113;
/// `BIO_C_SET_BUF_MEM`.
pub const BIO_C_SET_BUF_MEM: c_int = 114;
/// `BIO_C_GET_BUF_MEM_PTR`.
pub const BIO_C_GET_BUF_MEM_PTR: c_int = 115;
/// `BIO_C_GET_BUFF_NUM_LINES`.
pub const BIO_C_GET_BUFF_NUM_LINES: c_int = 116;
/// `BIO_C_SET_BUFF_SIZE`.
pub const BIO_C_SET_BUFF_SIZE: c_int = 117;
/// `BIO_C_SET_ACCEPT`.
pub const BIO_C_SET_ACCEPT: c_int = 118;
/// `BIO_C_SSL_MODE`.
pub const BIO_C_SSL_MODE: c_int = 119;
/// `BIO_C_GET_MD_CTX`.
pub const BIO_C_GET_MD_CTX: c_int = 120;
/// `BIO_C_SET_BUFF_READ_DATA`.
pub const BIO_C_SET_BUFF_READ_DATA: c_int = 122;
/// `BIO_C_GET_CONNECT`.
pub const BIO_C_GET_CONNECT: c_int = 123;
/// `BIO_C_GET_ACCEPT`.
pub const BIO_C_GET_ACCEPT: c_int = 124;
/// `BIO_C_SET_SSL_RENEGOTIATE_BYTES`.
pub const BIO_C_SET_SSL_RENEGOTIATE_BYTES: c_int = 125;
/// `BIO_C_GET_SSL_NUM_RENEGOTIATES`.
pub const BIO_C_GET_SSL_NUM_RENEGOTIATES: c_int = 126;
/// `BIO_C_SET_SSL_RENEGOTIATE_TIMEOUT`.
pub const BIO_C_SET_SSL_RENEGOTIATE_TIMEOUT: c_int = 127;
/// `BIO_C_FILE_SEEK`.
pub const BIO_C_FILE_SEEK: c_int = 128;
/// `BIO_C_GET_CIPHER_CTX`.
pub const BIO_C_GET_CIPHER_CTX: c_int = 129;
/// `BIO_C_SET_BUF_MEM_EOF_RETURN`.
pub const BIO_C_SET_BUF_MEM_EOF_RETURN: c_int = 130;
/// `BIO_C_SET_BIND_MODE`.
pub const BIO_C_SET_BIND_MODE: c_int = 131;
/// `BIO_C_GET_BIND_MODE`.
pub const BIO_C_GET_BIND_MODE: c_int = 132;
/// `BIO_C_FILE_TELL`.
pub const BIO_C_FILE_TELL: c_int = 133;
/// `BIO_C_GET_SOCKS`.
pub const BIO_C_GET_SOCKS: c_int = 134;
/// `BIO_C_SET_SOCKS`.
pub const BIO_C_SET_SOCKS: c_int = 135;
/// `BIO_C_SET_WRITE_BUF_SIZE`.
pub const BIO_C_SET_WRITE_BUF_SIZE: c_int = 136;
/// `BIO_C_GET_WRITE_BUF_SIZE`.
pub const BIO_C_GET_WRITE_BUF_SIZE: c_int = 137;
/// `BIO_C_MAKE_BIO_PAIR`.
pub const BIO_C_MAKE_BIO_PAIR: c_int = 138;
/// `BIO_C_DESTROY_BIO_PAIR`.
pub const BIO_C_DESTROY_BIO_PAIR: c_int = 139;
/// `BIO_C_GET_WRITE_GUARANTEE`.
pub const BIO_C_GET_WRITE_GUARANTEE: c_int = 140;
/// `BIO_C_GET_READ_REQUEST`.
pub const BIO_C_GET_READ_REQUEST: c_int = 141;
/// `BIO_C_SHUTDOWN_WR`.
pub const BIO_C_SHUTDOWN_WR: c_int = 142;
/// `BIO_C_NREAD0`.
pub const BIO_C_NREAD0: c_int = 143;
/// `BIO_C_NREAD`.
pub const BIO_C_NREAD: c_int = 144;
/// `BIO_C_NWRITE0`.
pub const BIO_C_NWRITE0: c_int = 145;
/// `BIO_C_NWRITE`.
pub const BIO_C_NWRITE: c_int = 146;
/// `BIO_C_RESET_READ_REQUEST`.
pub const BIO_C_RESET_READ_REQUEST: c_int = 147;
/// `BIO_C_SET_MD_CTX`.
pub const BIO_C_SET_MD_CTX: c_int = 148;
/// `BIO_C_SET_PREFIX`.
pub const BIO_C_SET_PREFIX: c_int = 149;
/// `BIO_C_GET_PREFIX`.
pub const BIO_C_GET_PREFIX: c_int = 150;
/// `BIO_C_SET_SUFFIX`.
pub const BIO_C_SET_SUFFIX: c_int = 151;
/// `BIO_C_GET_SUFFIX`.
pub const BIO_C_GET_SUFFIX: c_int = 152;
/// `BIO_C_SET_EX_ARG`.
pub const BIO_C_SET_EX_ARG: c_int = 153;
/// `BIO_C_GET_EX_ARG`.
pub const BIO_C_GET_EX_ARG: c_int = 154;
/// `BIO_C_SET_CONNECT_MODE`.
pub const BIO_C_SET_CONNECT_MODE: c_int = 155;
/// `BIO_C_SET_TFO`.
pub const BIO_C_SET_TFO: c_int = 156;
/// `BIO_C_SET_SOCK_TYPE`.
pub const BIO_C_SET_SOCK_TYPE: c_int = 157;
/// `BIO_C_GET_SOCK_TYPE`.
pub const BIO_C_GET_SOCK_TYPE: c_int = 158;
/// `BIO_C_GET_DGRAM_BIO`.
pub const BIO_C_GET_DGRAM_BIO: c_int = 159;

/// `BIO_CTRL_GET_WRITE_GUARANTEE` — the BIO-pair spelling of
/// `BIO_C_GET_WRITE_GUARANTEE`.
pub const BIO_CTRL_GET_WRITE_GUARANTEE: c_int = BIO_C_GET_WRITE_GUARANTEE;
/// `BIO_CTRL_GET_READ_REQUEST` — the BIO-pair spelling of
/// `BIO_C_GET_READ_REQUEST`.
pub const BIO_CTRL_GET_READ_REQUEST: c_int = BIO_C_GET_READ_REQUEST;
/// `BIO_CTRL_RESET_READ_REQUEST` — the BIO-pair spelling of
/// `BIO_C_RESET_READ_REQUEST`.
pub const BIO_CTRL_RESET_READ_REQUEST: c_int = BIO_C_RESET_READ_REQUEST;

// ---------------------------------------------------------------------------
// Error classes, from `err.h`.
//
// These are the `ERR_R_*` *common* reason codes and the two reason-flag bits.
// They were once documented here as coming from `cryptoerr.h`, with values
// (`1`, `154`, `106`, `114`, `42`) that header does not contain and that are not
// reason codes at all; `cryptoerr.h` declares no `ERR_R_*` name in the
// authority. Corrected against the header that does declare them, and composed
// from the header's own flags rather than written as literals, so a reader can
// check the arithmetic.
// ---------------------------------------------------------------------------

/// `ERR_LIB_SYS`.
pub const ERR_LIB_SYS: c_int = 2;
/// `ERR_LIB_CRYPTO`.
pub const ERR_LIB_CRYPTO: c_int = 15;
/// `ERR_LIB_BIO`.
pub const BIO_LIB_CODE: c_int = 32;
/// `ERR_RFLAG_FATAL` (`err.h`): `(0x1 << ERR_RFLAGS_OFFSET)`, `ERR_RFLAGS_OFFSET` 18.
pub const ERR_RFLAG_FATAL: c_int = 0x1 << 18;
/// `ERR_RFLAG_COMMON` (`err.h`): `(0x2 << ERR_RFLAGS_OFFSET)`.
pub const ERR_RFLAG_COMMON: c_int = 0x2 << 18;
/// `ERR_R_FATAL` (`err.h`): `(ERR_RFLAG_FATAL | ERR_RFLAG_COMMON)`.
pub const ERR_R_FATAL: c_int = ERR_RFLAG_FATAL | ERR_RFLAG_COMMON;
/// `ERR_R_SYS_LIB` (`err.h`): `(ERR_LIB_SYS | ERR_RFLAG_COMMON)`.
///
/// A *reason*, not a library, despite its value: `crypto/bio/bss_file.c` and
/// its siblings raise it with `ERR_LIB_BIO`, and `crypto/bio/bio_lib.c` switches
/// on it as a reason.
pub const ERR_R_SYS_LIB: c_int = ERR_LIB_SYS | ERR_RFLAG_COMMON;
/// `ERR_R_MALLOC_FAILURE` (`err.h`): `(256 | ERR_R_FATAL)`.
pub const ERR_R_MALLOC_FAILURE: c_int = 256 | ERR_R_FATAL;
/// `ERR_R_INIT_FAIL` (`err.h`): `(261 | ERR_R_FATAL)`.
pub const ERR_R_INIT_FAIL: c_int = 261 | ERR_R_FATAL;
/// `ERR_R_PASSED_NULL_PARAMETER` (`err.h`): `(258 | ERR_R_FATAL)`.
pub const ERR_R_PASSED_NULL_PARAMETER: c_int = 258 | ERR_R_FATAL;
/// `ERR_R_INTERNAL_ERROR` (`err.h`): `(259 | ERR_R_FATAL)`.
pub const ERR_R_INTERNAL_ERROR: c_int = 259 | ERR_R_FATAL;
/// `ERR_R_CRYPTO_LIB` (`err.h`): `(ERR_LIB_CRYPTO | ERR_RFLAG_COMMON)`.
pub const ERR_R_CRYPTO_LIB: c_int = ERR_LIB_CRYPTO | ERR_RFLAG_COMMON;

/// `BIO_R_ACCEPT_ERROR`.
pub const BIO_R_ACCEPT_ERROR: c_int = 100;
/// `BIO_R_BAD_FOPEN_MODE`.
pub const BIO_R_BAD_FOPEN_MODE: c_int = 101;
/// `BIO_R_LENGTH_TOO_LONG`.
pub const BIO_R_LENGTH_TOO_LONG: c_int = 102;
/// `BIO_R_CONNECT_ERROR`.
pub const BIO_R_CONNECT_ERROR: c_int = 103;
/// `BIO_R_TRANSFER_ERROR`.
pub const BIO_R_TRANSFER_ERROR: c_int = 104;
/// `BIO_R_TRANSFER_TIMEOUT`.
pub const BIO_R_TRANSFER_TIMEOUT: c_int = 105;
/// `BIO_R_NBIO_CONNECT_ERROR`.
pub const BIO_R_NBIO_CONNECT_ERROR: c_int = 110;
/// `BIO_R_NON_FATAL`.
pub const BIO_R_NON_FATAL: c_int = 112;
/// `BIO_R_NO_PORT_DEFINED`.
pub const BIO_R_NO_PORT_DEFINED: c_int = 113;
/// `BIO_R_UNABLE_TO_BIND_SOCKET`.
pub const BIO_R_UNABLE_TO_BIND_SOCKET: c_int = 117;
/// `BIO_R_UNABLE_TO_CREATE_SOCKET`.
pub const BIO_R_UNABLE_TO_CREATE_SOCKET: c_int = 118;
/// `BIO_R_UNABLE_TO_LISTEN_SOCKET`.
pub const BIO_R_UNABLE_TO_LISTEN_SOCKET: c_int = 119;
/// `BIO_R_UNINITIALIZED`.
pub const BIO_R_UNINITIALIZED: c_int = 120;
/// `BIO_R_UNSUPPORTED_METHOD`.
pub const BIO_R_UNSUPPORTED_METHOD: c_int = 121;
/// `BIO_R_WSASTARTUP`.
pub const BIO_R_WSASTARTUP: c_int = 122;
/// `BIO_R_IN_USE`.
pub const BIO_R_IN_USE: c_int = 123;
/// `BIO_R_BROKEN_PIPE`.
pub const BIO_R_BROKEN_PIPE: c_int = 124;
/// `BIO_R_INVALID_ARGUMENT`.
pub const BIO_R_INVALID_ARGUMENT: c_int = 125;
/// `BIO_R_WRITE_TO_READ_ONLY_BIO`.
pub const BIO_R_WRITE_TO_READ_ONLY_BIO: c_int = 126;
/// `BIO_R_NO_SUCH_FILE`.
pub const BIO_R_NO_SUCH_FILE: c_int = 128;
/// `BIO_R_AMBIGUOUS_HOST_OR_SERVICE`.
pub const BIO_R_AMBIGUOUS_HOST_OR_SERVICE: c_int = 129;
/// `BIO_R_MALFORMED_HOST_OR_SERVICE`.
pub const BIO_R_MALFORMED_HOST_OR_SERVICE: c_int = 130;
/// `BIO_R_UNSUPPORTED_PROTOCOL_FAMILY`.
pub const BIO_R_UNSUPPORTED_PROTOCOL_FAMILY: c_int = 131;
/// `BIO_R_GETSOCKNAME_ERROR`.
pub const BIO_R_GETSOCKNAME_ERROR: c_int = 132;
/// `BIO_R_GETSOCKNAME_TRUNCATED_ADDRESS`.
pub const BIO_R_GETSOCKNAME_TRUNCATED_ADDRESS: c_int = 133;
/// `BIO_R_GETTING_SOCKTYPE`.
pub const BIO_R_GETTING_SOCKTYPE: c_int = 134;
/// `BIO_R_INVALID_SOCKET`.
pub const BIO_R_INVALID_SOCKET: c_int = 135;
/// `BIO_R_LISTEN_V6_ONLY`.
pub const BIO_R_LISTEN_V6_ONLY: c_int = 136;
/// `BIO_R_TFO_DISABLED` — TCP Fast Open is supported by the kernel but turned
/// off. Not raised on this platform, whose kernel exposes no TFO switch to
/// query; it is part of the enumerated reason space `ERR_reason_error_string`
/// answers for.
pub const BIO_R_TFO_DISABLED: c_int = 106;
/// `BIO_R_TFO_NO_KERNEL_SUPPORT` — the kernel has no TFO support to query. As for
/// [`BIO_R_TFO_DISABLED`], not raised here.
pub const BIO_R_TFO_NO_KERNEL_SUPPORT: c_int = 108;
/// `BIO_R_UNABLE_TO_TFO` — a TFO socket option was refused. Raised by
/// `BIO_connect` and `BIO_listen` for `BIO_SOCK_TFO`.
pub const BIO_R_UNABLE_TO_TFO: c_int = 109;
/// `BIO_FAMILY_IPV4` — the family value `BIO_set_conn_ip_family` accepts.
pub const BIO_FAMILY_IPV4: c_int = 4;
/// `BIO_FAMILY_IPV6`.
pub const BIO_FAMILY_IPV6: c_int = 6;
/// `BIO_FAMILY_IPANY`.
pub const BIO_FAMILY_IPANY: c_int = 256;
/// `BIO_R_UNABLE_TO_KEEPALIVE`.
pub const BIO_R_UNABLE_TO_KEEPALIVE: c_int = 137;
/// `BIO_R_UNABLE_TO_NODELAY`.
pub const BIO_R_UNABLE_TO_NODELAY: c_int = 138;
/// `BIO_R_UNABLE_TO_REUSEADDR`.
pub const BIO_R_UNABLE_TO_REUSEADDR: c_int = 139;
/// `BIO_R_UNKNOWN_INFO_TYPE`.
pub const BIO_R_UNKNOWN_INFO_TYPE: c_int = 140;
/// `BIO_R_ADDRINFO_ADDR_IS_NOT_AF_INET`.
pub const BIO_R_ADDRINFO_ADDR_IS_NOT_AF_INET: c_int = 141;
/// `BIO_R_LOOKUP_RETURNED_NOTHING`.
pub const BIO_R_LOOKUP_RETURNED_NOTHING: c_int = 142;
/// `BIO_R_NO_ACCEPT_ADDR_OR_SERVICE_SPECIFIED`.
pub const BIO_R_NO_ACCEPT_ADDR_OR_SERVICE_SPECIFIED: c_int = 143;
/// `BIO_R_NO_HOSTNAME_OR_SERVICE_SPECIFIED`.
pub const BIO_R_NO_HOSTNAME_OR_SERVICE_SPECIFIED: c_int = 144;
/// `BIO_R_UNAVAILABLE_IP_FAMILY`.
pub const BIO_R_UNAVAILABLE_IP_FAMILY: c_int = 145;
/// `BIO_R_UNSUPPORTED_IP_FAMILY`.
pub const BIO_R_UNSUPPORTED_IP_FAMILY: c_int = 146;
/// `BIO_R_CONNECT_TIMEOUT`.
pub const BIO_R_CONNECT_TIMEOUT: c_int = 147;
/// `BIO_R_PORT_MISMATCH`.
pub const BIO_R_PORT_MISMATCH: c_int = 150;
/// `BIO_R_PEER_ADDR_NOT_AVAILABLE`.
pub const BIO_R_PEER_ADDR_NOT_AVAILABLE: c_int = 151;
/// `BIO_R_LOCAL_ADDR_NOT_AVAILABLE` — returned by the datagram-pair read and
/// write paths when the caller asks for the local address without having enabled
/// it.
pub const BIO_R_LOCAL_ADDR_NOT_AVAILABLE: c_int = 111;

/// `BIO_SOCK_REUSEADDR`.
pub const BIO_SOCK_REUSEADDR: c_int = 0x01;
/// `BIO_SOCK_V6_ONLY`.
pub const BIO_SOCK_V6_ONLY: c_int = 0x02;
/// `BIO_SOCK_KEEPALIVE`.
pub const BIO_SOCK_KEEPALIVE: c_int = 0x04;
/// `BIO_SOCK_NONBLOCK`.
pub const BIO_SOCK_NONBLOCK: c_int = 0x08;
/// `BIO_SOCK_NODELAY`.
pub const BIO_SOCK_NODELAY: c_int = 0x10;
/// `BIO_SOCK_TFO`.
pub const BIO_SOCK_TFO: c_int = 0x20;

/// `BIO_FP_READ`.
pub const BIO_FP_READ: c_int = 0x02;
/// `BIO_FP_WRITE`.
pub const BIO_FP_WRITE: c_int = 0x04;
/// `BIO_FP_APPEND`.
pub const BIO_FP_APPEND: c_int = 0x08;
/// `BIO_FP_TEXT`.
pub const BIO_FP_TEXT: c_int = 0x10;

/// `BIO_PARSE_PRIO_HOST`.
pub const BIO_PARSE_PRIO_HOST: c_int = 0;
/// `BIO_PARSE_PRIO_SERV`.
pub const BIO_PARSE_PRIO_SERV: c_int = 1;
/// `BIO_LOOKUP_CLIENT`.
pub const BIO_LOOKUP_CLIENT: c_int = 0;
/// `BIO_LOOKUP_SERVER`.
pub const BIO_LOOKUP_SERVER: c_int = 1;

/// `BIO_DGRAM_CAP_HANDLES_SRC_ADDR`.
pub const BIO_DGRAM_CAP_HANDLES_SRC_ADDR: c_int = 1 << 0;
/// `BIO_DGRAM_CAP_HANDLES_DST_ADDR`.
pub const BIO_DGRAM_CAP_HANDLES_DST_ADDR: c_int = 1 << 1;
/// `BIO_DGRAM_CAP_PROVIDES_SRC_ADDR`.
pub const BIO_DGRAM_CAP_PROVIDES_SRC_ADDR: c_int = 1 << 2;
/// `BIO_DGRAM_CAP_PROVIDES_DST_ADDR`.
pub const BIO_DGRAM_CAP_PROVIDES_DST_ADDR: c_int = 1 << 3;

/// `BIO_POLL_DESCRIPTOR_TYPE_NONE`.
pub const BIO_POLL_DESCRIPTOR_TYPE_NONE: u32 = 0;
/// `BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD`.
pub const BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD: u32 = 1;
/// `BIO_POLL_DESCRIPTOR_TYPE_SSL`.
pub const BIO_POLL_DESCRIPTOR_TYPE_SSL: u32 = 2;
