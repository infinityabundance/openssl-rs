# Runtime item classification — `src/ssl/**`

Base `66d69a0dc`. Distinct items referenced via `crate::runtime::*` paths and
`use crate::runtime::{...}` grouped imports (braces expanded). Ref count = qualified-path
occurrences + import mentions. Allocation via `CRYPTO_malloc`/`CRYPTO_free` is STATEFUL
(allocator-hook seam, `RT-ALLOC.md` §9).

**Totals by reference:** STATELESS **317**, STATEFUL **94**, TYPE-ONLY **138**, UNRESOLVED **7**; distinct items **223**.

| refs | item | class | reason | definition |
|---:|---|---|---|---|
| 34 | `SeamFile` | TYPE-ONLY | used as a type/handle | src/runtime/mem_coords.rs:21 |
| 32 | `raise_with` | STATEFUL | thread-local error queue | src/runtime/err.rs:1166 |
| 30 | `OwnedBuf` | TYPE-ONLY | used as a type/handle | src/runtime/owned_buf.rs:39 |
| 17 | `Bio` | TYPE-ONLY | used as a type/handle | src/runtime/bio/mod.rs:873 |
| 14 | `BIO_new` | STATEFUL | allocator seam | src/runtime/bio/mod.rs:1086 |
| 14 | `OPENSSL_sk_num` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:574 |
| 13 | `BIO_ctrl` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:890 |
| 12 | `OPENSSL_sk_value` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:591 |
| 10 | `BIO_read` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:239 |
| 10 | `BIO_s_mem` | STATELESS | operates on caller/object state only | src/runtime/bio/bss_mem.rs:123 |
| 10 | `OwnedCStr` | TYPE-ONLY | used as a type/handle | src/runtime/owned_str.rs:256 |
| 9 | `OpenSslStack` | TYPE-ONLY | used as a type/handle | src/runtime/stack.rs:76 |
| 9 | `SecretArray` | TYPE-ONLY | used as a type/handle | src/runtime/secret.rs:378 |
| 8 | `BIO_free` | STATEFUL | allocator seam | src/runtime/bio/mod.rs:1140 |
| 8 | `BIO_s_file` | STATELESS | operates on caller/object state only | src/runtime/bio/bss_file.rs:82 |
| 7 | `BIO_write` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:372 |
| 7 | `CRYPTO_get_ex_new_index` | STATEFUL | global REGISTRY Mutex | src/runtime/ex_data.rs:279 |
| 7 | `OPENSSL_sk_free` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:464 |
| 7 | `OPENSSL_sk_new_null` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:389 |
| 7 | `OPENSSL_sk_push` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:648 |
| 7 | `OwnedCtx` | TYPE-ONLY | used as a type/handle | src/runtime/bio/owned.rs:126 |
| 6 | `BIO_ctrl_pending` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:1031 |
| 6 | `NID_undef` | STATELESS | compile-time constant/table entry | src/runtime/confmod/asn1.rs:86 |
| 5 | `CryptoExData` | TYPE-ONLY | used as a type/handle | src/runtime/ex_data.rs:134 |
| 4 | `BIO_CLOSE` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:160 |
| 4 | `BIO_dump_indent` | STATELESS | operates on caller/object state only | src/runtime/bio/dump.rs:219 |
| 3 | `BIO_C_SET_FILENAME` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:384 |
| 3 | `BIO_FLAGS_READ` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:173 |
| 3 | `BIO_FP_READ` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:655 |
| 3 | `BIO_printf` | STATELESS | operates on caller/object state only | src/runtime/bio/print.rs:24 |
| 3 | `CONF_parse_list` | STATEFUL | buffer via allocator seam | src/runtime/conf/modparse.rs:171 |
| 3 | `CtxDestroy` | TYPE-ONLY | used as a type/handle | src/runtime/bio/owned.rs:101 |
| 3 | `DownRef` | TYPE-ONLY | used as a type/handle | src/runtime/refcount.rs:85 |
| 3 | `OBJ_nid2sn` | STATEFUL | locks global NAMES/OBJ_DB | src/runtime/obj.rs:1270 |
| 3 | `down_ref` | STATELESS | operates on caller/object state only | src/runtime/refcount.rs:117 |
| 3 | `up_ref` | STATELESS | operates on caller/object state only | src/runtime/refcount.rs:163 |
| 3 | `zero_state_sweep` | STATEFUL | test macro over global zero-state registry | src/runtime/bio/zero_state.rs:36 |
| 2 | `BIO_CTRL_FLUSH` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:227 |
| 2 | `BIO_C_GET_FD` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:378 |
| 2 | `BIO_FLAGS_SHOULD_RETRY` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:181 |
| 2 | `BIO_FLAGS_WRITE` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:175 |
| 2 | `BIO_NOCLOSE` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:158 |
| 2 | `BIO_TYPE_SOCKET` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:119 |
| 2 | `BIO_find_type` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1625 |
| 2 | `BIO_method_type` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1840 |
| 2 | `BIO_new_bio_pair` | STATELESS | compile-time constant/table entry | src/runtime/bio/bss_bio.rs:792 |
| 2 | `BIO_next` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1585 |
| 2 | `BIO_push` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1514 |
| 2 | `BIO_puts` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:612 |
| 2 | `BIO_s_socket` | STATELESS | compile-time constant/table entry | src/runtime/bio/bss_sock.rs:58 |
| 2 | `BIO_up_ref` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1103 |
| 2 | `BioPollDescriptor` | TYPE-ONLY | used as a type/handle | src/runtime/bio/mod.rs:736 |
| 2 | `CRYPTO_EX_INDEX_SSL` | STATELESS | compile-time constant/table entry | src/runtime/ex_data.rs:91 |
| 2 | `CRYPTO_EX_INDEX_SSL_CTX` | STATELESS | compile-time constant/table entry | src/runtime/ex_data.rs:93 |
| 2 | `CRYPTO_dup_ex_data` | STATEFUL | allocator seam + callbacks | src/runtime/ex_data.rs:543 |
| 2 | `CRYPTO_free_ex_data` | STATEFUL | callbacks + seam free | src/runtime/ex_data.rs:485 |
| 2 | `CRYPTO_get_ex_data` | STATELESS | operates on caller/object state only | src/runtime/ex_data.rs:406 |
| 2 | `CRYPTO_new_ex_data` | STATEFUL | allocator seam + callbacks | src/runtime/ex_data.rs:438 |
| 2 | `CRYPTO_set_ex_data` | STATELESS | operates on caller/object state only | src/runtime/ex_data.rs:353 |
| 2 | `CStrSlot` | TYPE-ONLY | used as a type/handle | src/runtime/member_slot.rs:59 |
| 2 | `NID_sha256` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:788 |
| 2 | `NID_sha512` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:790 |
| 2 | `OBJ_nid2ln` | STATEFUL | locks global NAMES/OBJ_DB | src/runtime/obj.rs:1284 |
| 2 | `OPENSSL_sk_delete` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:912 |
| 2 | `OPENSSL_sk_dup` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:1134 |
| 2 | `OPENSSL_sk_find` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:1071 |
| 2 | `OPENSSL_sk_new_reserve` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:395 |
| 2 | `OPENSSL_sk_pop_free` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:519 |
| 2 | `REF_DESTROYING` | STATELESS | compile-time constant/table entry | src/runtime/refcount.rs:82 |
| 2 | `SSL_R_CERTIFICATE_VERIFY_FAILED` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2856 |
| 2 | `SSL_R_POLL_REQUEST_NOT_SUPPORTED` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3176 |
| 2 | `SSL_R_SSL3_EXT_INVALID_MAX_FRAGMENT_LENGTH` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3248 |
| 2 | `events` | STATEFUL | thread-local cleansing hooks | src/runtime/secret.rs:479 |
| 2 | `free_probe` | STATEFUL | allocator hook probe state | src/runtime/mem.rs:550 |
| 2 | `memcmp` | STATELESS | operates on caller/object state only | src/runtime/bio/sys.rs:923 |
| 2 | `openssl_rs_err_set_error` | STATEFUL | thread-local error queue | src/runtime/err.rs:1354 |
| 2 | `strlen` | STATELESS | operates on caller/object state only | src/runtime/bio/sys.rs:921 |
| 1 | `BIO_CTRL_DUP` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:229 |
| 1 | `BIO_CTRL_GET_CLOSE` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:221 |
| 1 | `BIO_CTRL_GET_RPOLL_DESCRIPTOR` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:324 |
| 1 | `BIO_CTRL_GET_WPOLL_DESCRIPTOR` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:326 |
| 1 | `BIO_CTRL_INFO` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:211 |
| 1 | `BIO_CTRL_PENDING` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:225 |
| 1 | `BIO_CTRL_POP` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:219 |
| 1 | `BIO_CTRL_PUSH` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:217 |
| 1 | `BIO_CTRL_RESET` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:207 |
| 1 | `BIO_CTRL_SET_CALLBACK` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:233 |
| 1 | `BIO_CTRL_SET_CLOSE` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:223 |
| 1 | `BIO_CTRL_WPENDING` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:231 |
| 1 | `BIO_C_DO_STATE_MACHINE` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:372 |
| 1 | `BIO_C_GET_SSL` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:388 |
| 1 | `BIO_C_GET_SSL_NUM_RENEGOTIATES` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:418 |
| 1 | `BIO_C_SET_FD` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:376 |
| 1 | `BIO_C_SET_SSL` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:386 |
| 1 | `BIO_C_SET_SSL_RENEGOTIATE_BYTES` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:416 |
| 1 | `BIO_C_SET_SSL_RENEGOTIATE_TIMEOUT` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:420 |
| 1 | `BIO_C_SSL_MODE` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:406 |
| 1 | `BIO_FLAGS_IN_EOF` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:189 |
| 1 | `BIO_FLAGS_IO_SPECIAL` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:177 |
| 1 | `BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:746 |
| 1 | `BIO_POLL_DESCRIPTOR_TYPE_SSL` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:748 |
| 1 | `BIO_RR_ACCEPT` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:363 |
| 1 | `BIO_RR_CONNECT` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:361 |
| 1 | `BIO_RR_SSL_X509_LOOKUP` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:359 |
| 1 | `BIO_TYPE_DESCRIPTOR` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:100 |
| 1 | `BIO_TYPE_SSL` | STATELESS | compile-time constant/table entry | src/runtime/bio/mod.rs:123 |
| 1 | `BIO_callback_ctrl` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:958 |
| 1 | `BIO_clear_flags` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1385 |
| 1 | `BIO_copy_next_retry` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1482 |
| 1 | `BIO_f_brotli` | STATELESS | operates on caller/object state only | src/runtime/bio/comp.rs:62 |
| 1 | `BIO_f_buffer` | STATELESS | operates on caller/object state only | src/runtime/bio/bf_buff.rs:119 |
| 1 | `BIO_f_zlib` | STATELESS | operates on caller/object state only | src/runtime/bio/comp.rs:46 |
| 1 | `BIO_f_zstd` | STATELESS | operates on caller/object state only | src/runtime/bio/comp.rs:54 |
| 1 | `BIO_free_all` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1238 |
| 1 | `BIO_get_data` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1284 |
| 1 | `BIO_get_init` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1313 |
| 1 | `BIO_get_retry_reason` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1400 |
| 1 | `BIO_get_rpoll_descriptor` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:1167 |
| 1 | `BIO_get_shutdown` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1342 |
| 1 | `BIO_get_wpoll_descriptor` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:1183 |
| 1 | `BIO_indent` | STATELESS | operates on caller/object state only | src/runtime/bio/print.rs:40 |
| 1 | `BIO_int_ctrl` | STATELESS | operates on caller/object state only | src/runtime/bio/iolib.rs:846 |
| 1 | `BIO_meth_free` | STATELESS | compile-time constant/table entry | src/runtime/bio/method.rs:281 |
| 1 | `BIO_meth_new` | STATELESS | compile-time constant/table entry | src/runtime/bio/method.rs:245 |
| 1 | `BIO_meth_set_write` | STATELESS | compile-time constant/table entry | src/runtime/bio/method.rs:296 |
| 1 | `BIO_pop` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1555 |
| 1 | `BIO_s_connect` | STATELESS | operates on caller/object state only | src/runtime/bio/bss_conn.rs:257 |
| 1 | `BIO_set_data` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1268 |
| 1 | `BIO_set_flags` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1356 |
| 1 | `BIO_set_init` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1298 |
| 1 | `BIO_set_next` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1604 |
| 1 | `BIO_set_retry_reason` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1414 |
| 1 | `BIO_set_shutdown` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1327 |
| 1 | `BIO_test_flags` | STATELESS | operates on caller/object state only | src/runtime/bio/mod.rs:1371 |
| 1 | `BioInfoCb` | TYPE-ONLY | used as a type/handle | src/runtime/bio/mod.rs:751 |
| 1 | `BioMethod` | TYPE-ONLY | used as a type/handle | src/runtime/bio/bf_buff.rs:119 |
| 1 | `COMP_get_name` | STATELESS | operates on caller/object state only | src/runtime/bio/comp.rs:262 |
| 1 | `COMP_get_type` | STATELESS | operates on caller/object state only | src/runtime/bio/comp.rs:239 |
| 1 | `CRYPTO_EX_INDEX_SSL_SESSION` | STATELESS | compile-time constant/table entry | src/runtime/ex_data.rs:95 |
| 1 | `CRYPTO_EX_INDEX_X509_STORE_CTX` | STATELESS | compile-time constant/table entry | src/runtime/ex_data.rs:101 |
| 1 | `CRYPTO_THREAD_lock_free` | UNRESOLVED | definition not read within budget; alloc/lock statefulness unverified | src/runtime/thread.rs:733 |
| 1 | `CRYPTO_THREAD_lock_new` | UNRESOLVED | definition not read within budget; alloc/lock statefulness unverified | src/runtime/thread.rs:489 |
| 1 | `CRYPTO_THREAD_read_lock` | UNRESOLVED | definition not read within budget; alloc/lock statefulness unverified | src/runtime/thread.rs:508 |
| 1 | `CRYPTO_THREAD_unlock` | UNRESOLVED | definition not read within budget; alloc/lock statefulness unverified | src/runtime/thread.rs:607 |
| 1 | `CRYPTO_THREAD_write_lock` | UNRESOLVED | definition not read within budget; alloc/lock statefulness unverified | src/runtime/thread.rs:559 |
| 1 | `CRYPTO_free` | STATEFUL | allocator hook statics | src/runtime/mem.rs:998 |
| 1 | `CRYPTO_malloc` | STATEFUL | allocator hook statics | src/runtime/mem.rs:662 |
| 1 | `CRYPTO_set_mem_functions` | STATEFUL | writes allocator hook statics | src/runtime/mem.rs:1210 |
| 1 | `CRYPTO_zalloc` | STATEFUL | allocator hook statics | src/runtime/mem.rs:679 |
| 1 | `CompMethod` | TYPE-ONLY | used as a type/handle | src/runtime/bio/comp.rs:119 |
| 1 | `CryptoRwlock` | TYPE-ONLY | used as a type/handle | src/runtime/thread.rs:171 |
| 1 | `NID_ML_DSA_44` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:822 |
| 1 | `NID_ML_DSA_65` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:823 |
| 1 | `NID_ML_DSA_87` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:824 |
| 1 | `NID_dsaWithSHA1` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:79 |
| 1 | `NID_dsa_with_SHA256` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:807 |
| 1 | `NID_ecdsa_with_SHA1` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:115 |
| 1 | `NID_ecdsa_with_SHA224` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:118 |
| 1 | `NID_ecdsa_with_SHA256` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:119 |
| 1 | `NID_ecdsa_with_SHA384` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:120 |
| 1 | `NID_ecdsa_with_SHA512` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:121 |
| 1 | `NID_sha1` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:588 |
| 1 | `NID_sha1WithRSAEncryption` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:178 |
| 1 | `NID_sha224` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:791 |
| 1 | `NID_sha224WithRSAEncryption` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:186 |
| 1 | `NID_sha256WithRSAEncryption` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:183 |
| 1 | `NID_sha384` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:789 |
| 1 | `NID_sha384WithRSAEncryption` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:184 |
| 1 | `NID_sha512WithRSAEncryption` | STATELESS | compile-time constant/table entry | src/runtime/obj_table.rs:185 |
| 1 | `OBJ_txt2nid` | STATEFUL | locks global OBJ_DB | src/runtime/obj.rs:1437 |
| 1 | `OPENSSL_DIR_end` | UNRESOLVED | definition not read within budget; alloc/lock statefulness unverified | src/runtime/dir.rs:183 |
| 1 | `OPENSSL_DIR_read` | UNRESOLVED | definition not read within budget; alloc/lock statefulness unverified | src/runtime/dir.rs:110 |
| 1 | `OPENSSL_INIT_ADD_ALL_CIPHERS` | STATELESS | compile-time constant/table entry | src/runtime/init.rs:177 |
| 1 | `OPENSSL_INIT_ADD_ALL_DIGESTS` | STATELESS | compile-time constant/table entry | src/runtime/init.rs:179 |
| 1 | `OPENSSL_INIT_LOAD_CONFIG` | STATELESS | compile-time constant/table entry | src/runtime/init.rs:187 |
| 1 | `OPENSSL_init_crypto` | STATEFUL | global init state | src/runtime/init.rs:739 |
| 1 | `OPENSSL_sk_insert` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:820 |
| 1 | `OPENSSL_sk_set_cmp_func` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:1037 |
| 1 | `OPENSSL_sk_sort` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:983 |
| 1 | `OPENSSL_sk_unshift` | STATELESS | operates on caller/object state only | src/runtime/stack.rs:900 |
| 1 | `OpenSslDirCtx` | TYPE-ONLY | used as a type/handle | src/runtime/dir.rs:56 |
| 1 | `OpenSslInitSettings` | TYPE-ONLY | used as a type/handle | src/runtime/conf/init_settings.rs:40 |
| 1 | `PEM_R_NO_START_LINE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:1992 |
| 1 | `SSL_R_AT_LEAST_TLS_1_2_NEEDED_IN_SUITEB_MODE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2760 |
| 1 | `SSL_R_CLIENTHELLO_TLSEXT` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2866 |
| 1 | `SSL_R_CONTEXT_NOT_DANE_ENABLED` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2882 |
| 1 | `SSL_R_DANE_ALREADY_ENABLED` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2892 |
| 1 | `SSL_R_DANE_CANNOT_OVERRIDE_MTYPE_FULL` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2894 |
| 1 | `SSL_R_DANE_NOT_ENABLED` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2896 |
| 1 | `SSL_R_DANE_TLSA_BAD_CERTIFICATE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2898 |
| 1 | `SSL_R_DANE_TLSA_BAD_CERTIFICATE_USAGE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2900 |
| 1 | `SSL_R_DANE_TLSA_BAD_DATA_LENGTH` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2902 |
| 1 | `SSL_R_DANE_TLSA_BAD_DIGEST_LENGTH` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2904 |
| 1 | `SSL_R_DANE_TLSA_BAD_MATCHING_TYPE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2906 |
| 1 | `SSL_R_DANE_TLSA_BAD_PUBLIC_KEY` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2908 |
| 1 | `SSL_R_DANE_TLSA_BAD_SELECTOR` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2910 |
| 1 | `SSL_R_DANE_TLSA_NULL_DATA` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2912 |
| 1 | `SSL_R_ERROR_IN_RECEIVED_CIPHER_LIST` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2946 |
| 1 | `SSL_R_ERROR_SETTING_TLSA_BASE_DOMAIN` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2950 |
| 1 | `SSL_R_INVALID_ALERT` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:2994 |
| 1 | `SSL_R_INVALID_STATUS_RESPONSE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3030 |
| 1 | `SSL_R_NO_CIPHERS_SPECIFIED` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3102 |
| 1 | `SSL_R_NO_PROTOCOLS_AVAILABLE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3120 |
| 1 | `SSL_R_NO_RENEGOTIATION` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3122 |
| 1 | `SSL_R_NO_SHARED_CIPHER` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3126 |
| 1 | `SSL_R_OCSP_CALLBACK_FAILURE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3154 |
| 1 | `SSL_R_PACKET_LENGTH_TOO_LONG` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3162 |
| 1 | `SSL_R_SSL3_EXT_INVALID_SERVERNAME` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3250 |
| 1 | `SSL_R_SSL3_EXT_INVALID_SERVERNAME_TYPE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3252 |
| 1 | `SSL_R_TOO_MANY_WARN_ALERTS` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3368 |
| 1 | `SSL_R_UNEXPECTED_EOF_WHILE_READING` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3384 |
| 1 | `SSL_R_UNKNOWN_ALERT_TYPE` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3392 |
| 1 | `SSL_R_UNSUPPORTED_PROTOCOL` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3432 |
| 1 | `SSL_R_VERSION_TOO_HIGH` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3442 |
| 1 | `SSL_R_VERSION_TOO_LOW` | STATELESS | compile-time constant/table entry | src/runtime/err_reasons.rs:3444 |
| 1 | `SecretBuf` | TYPE-ONLY | used as a type/handle | src/runtime/secret.rs:90 |
| 1 | `conf_ssl_get` | STATELESS | operates on caller/object state only | src/runtime/conf/conf_ssl.rs:234 |
| 1 | `conf_ssl_get_cmd` | STATELESS | operates on caller/object state only | src/runtime/conf/conf_ssl.rs:293 |
| 1 | `conf_ssl_name_find` | STATELESS | operates on caller/object state only | src/runtime/conf/conf_ssl.rs:261 |
| 1 | `openssl_init_crypto` | STATEFUL | crypto_abi init bridge | src/runtime/dso_shared.rs:447 |
| 1 | `peek_last_lib` | STATEFUL | thread-local error queue | src/runtime/err.rs:589 |
| 1 | `peek_last_reason` | STATEFUL | thread-local error queue | src/runtime/err.rs:569 |
| 1 | `reset` | STATEFUL | thread-local cleansing hook reset | src/runtime/secret.rs |

## Unresolved (counted separately, not guessed)

`CRYPTO_THREAD_lock_free`, `CRYPTO_THREAD_lock_new`, `CRYPTO_THREAD_read_lock`, `CRYPTO_THREAD_unlock`, `CRYPTO_THREAD_write_lock`, `OPENSSL_DIR_end`, `OPENSSL_DIR_read`

## Hard cases

No STATEFUL item is used by value or has its fields accessed in `src/ssl/**`; stateful items
are called as functions. Value/field-access types are ownership handles (`OwnedBuf`,
`OwnedCStr`, `OwnedCtx`, `CStrSlot`, `SecretArray`) and the zero-state `SeamFile` newtype;
their constructors/destructors are the stateful allocator-seam boundary.
