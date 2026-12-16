// [Alien pure view (rust) | 24 fns, 0 structs | 0 effectful]

/// Static error strings for invalid midstate/block arguments passed to HMAC-SHA256 and SHA-256 midstate builtins.
pub fn xa_air_rt_w1d_hmac_data() -> Val {
    vec![
        vec![
            sym("data"),
            "rt_d_hmac_sha256_bad_st",
            "string",
            "bytes-hmac-sha256-mac: state must be 64 bytes\n"
        ],
        vec![
            sym("data"),
            "rt_d_hmac_sha384_bad_st",
            "string",
            "bytes-hmac-sha384-mac: state must be 128 bytes\n"
        ],
        vec![
            sym("data"),
            "rt_d_sha256_mid_bad_blk",
            "string",
            "bytes-sha256-midstate: input length must be a positive multiple of 64\n"
        ],
        vec![
            sym("data"),
            "rt_d_sha256_mid_bad_arg",
            "string",
            "bytes-sha256-from-midstate: invalid state, prefix, or output length\n"
        ],
        vec![
            sym("data"),
            "rt_d_sha256_slice_bad_arg",
            "string",
            "bytes-sha256-slice: invalid offset, length, or total size\n"
        ],
        vec![sym("data"), "rt_d_cc_bad_key", "string", "bytes-chacha20: key must be 32 bytes\n"],
        vec![sym("data"), "rt_d_cc_bad_nonce", "string", "bytes-chacha20: nonce must be 12 bytes\n"],
        vec![sym("data"), "rt_d_cc_bad_ctr", "string", "bytes-chacha20: counter out of u32 range\n"],
        vec![sym("data"), "rt_d_cc_ctr_ovf", "string", "bytes-chacha20: counter overflow\n"],
        vec![
            sym("data"),
            "rt_d_hkdf_bad_arg",
            "string",
            "bytes-hkdf-sha256: invalid label, context, or output length\n"
        ]
    ]
}

/// Precompute 64-byte opaque HMAC-SHA256 midstate `ipad_st[32] || opad_st[32]` into `out_obj + 16`, wiping scratch.
// local
fn xa_air_rt_w1d_hmac_init_raw_routine() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_hmac_sha256_init_raw",
            vec![vec![sym("$x7"), sym("kp"), sym("klen"), sym("out_obj")]],
            sym("val"),
            vec![
                sym("call-void"),
                "rt_w1d_hmac_sha256_midstate_raw",
                sym("kp"),
                sym("klen"),
                vec![sym("i64->ptr"), vec![sym("+"), sym("out_obj"), 16]]
            ],
            vec![
                sym("if"),
                vec![sym("=="), vec![sym("call"), "rt_w1d_sha256_hw_flag"], 0],
                vec![sym("call-void"), "rt_w1d_aes_scrub_stack"]
            ],
            vec![sym("ret"), vec![sym("i64->val"), vec![sym("or"), sym("out_obj"), 2]]]
        ]
    ]
}

/// Frameless tailcall entrypoint `bytes-hmac-sha256-init(key) -> str(64)` plus GC-safe slow/sandbox helper.
// local
fn xa_air_rt_w1d_hmac_init_builtin() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_hmac_sha256_init_slow",
            vec![vec![sym("key"), sym("val")]],
            sym("val"),
            vec![
                sym("if"),
                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                vec![
                    sym("$x8"),
                    vec![
                        sym("klen0"),
                        vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("key")], 2], 8],
                        sym("kcost"),
                        vec![sym("select"), vec![sym(">"), sym("klen0"), 64], sym("klen0"), 0]
                    ],
                    vec![sym("call-void"), "rt_w1d_sb_charge", vec![sym("+"), 2, vec![sym("shr"), sym("kcost"), 6]]]
                ]
            ],
            vec![
                sym("let*"),
                vec![
                    vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 64]],
                    vec![
                        sym("$x2"),
                        sym("ok"),
                        vec![sym("-"), vec![sym("val->i64"), sym("key")], 2],
                        sym("klen"),
                        vec![sym("$x6"), sym("ok"), 8],
                        sym("oo"),
                        vec![sym("-"), vec![sym("val->i64"), sym("out")], 2]
                    ]
                ],
                vec![
                    sym("tailcall"),
                    "rt_w1d_hmac_sha256_init_raw",
                    vec![sym("+"), sym("ok"), 16],
                    sym("klen"),
                    sym("oo")
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_hmac_sha256_init",
            vec![vec![sym("key"), sym("val")]],
            sym("val"),
            vec![
                sym("$x9"),
                vec![sym("wk"), vec![sym("val->i64"), sym("key")]],
                vec![sym("$x16"), vec![sym("!="), vec![sym("and"), sym("wk"), 7], 2], "rt_w1d_err_not_str_val"],
                vec![
                    sym("$x8"),
                    vec![
                        sym("hp0"),
                        vec![sym("hp-get")],
                        sym("lim"),
                        vec![sym("hl-get")],
                        sym("nxt"),
                        vec![sym("+"), sym("hp0"), 88]
                    ],
                    vec![
                        sym("$x16"),
                        vec![
                            sym("or"),
                            vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                            vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                            vec![sym("u<"), sym("nxt"), sym("hp0")],
                            vec![sym("u>"), sym("nxt"), sym("lim")]
                        ],
                        "rt_w1d_hmac_sha256_init_slow",
                        sym("key")
                    ],
                    vec![sym("hp-set"), sym("nxt")],
                    vec![
                        sym("let*"),
                        vec![
                            vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]],
                            vec![
                                sym("$x2"),
                                sym("ok"),
                                vec![sym("-"), sym("wk"), 2],
                                sym("klen"),
                                vec![sym("$x6"), sym("ok"), 8]
                            ]
                        ],
                        vec![sym("$x3"), sym("op"), 0, 22544, 8, 64, 80, 0],
                        vec![
                            sym("tailcall"),
                            "rt_w1d_hmac_sha256_init_raw",
                            vec![sym("+"), sym("ok"), 16],
                            sym("klen"),
                            sym("hp0")
                        ]
                    ]
                ]
            ]
        ]
    ]
}

/// Compute 32-byte HMAC-SHA256 tag from precomputed 64-byte midstate `stp` into `out_obj + 16`, wiping scratch.
// local
fn xa_air_rt_w1d_hmac_mac_raw_routine() -> Val {
    vec![vec![sym("routine"), "rt_w1d_hmac_sha256_mac_raw", vec![vec![sym("$x7"), sym("stp"), sym("mp"), sym("mlen"), sym("out_obj")]], sym("val"), vec![
        sym("let*"),
        vec![
            vec![sym("scratch"), sym("ptr"), vec![sym("alloca"), 160]],
            vec![sym("mblk"), sym("ptr"), vec![sym("ptr+"), sym("scratch"), 32]],
            vec![sym("sptr"), sym("ptr"), vec![sym("i64->ptr"), sym("stp")]],
            vec![sym("$x2"), sym("shani"), vec![sym("call"), "rt_w1d_sha256_hw_flag"], sym("pos"), 0]
        ],
        vec![
            sym("vstore"),
            vec![sym("vec"), sym("i8"), 16],
            sym("scratch"),
            0,
            vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("sptr"), 0]
        ],
        vec![
            sym("vstore"),
            vec![sym("vec"), sym("i8"), 16],
            sym("scratch"),
            16,
            vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("sptr"), 16]
        ],
        vec![
            sym("if"),
            vec![sym(">="), sym("mlen"), 64],
            vec![
                sym("$x9"),
                vec![sym("nblks"), vec![sym("shr"), sym("mlen"), 6]],
                vec![
                    sym("$x12"),
                    sym("shani"),
                    vec![sym("call-void"), "rt_sha256_blocks_shani", sym("scratch"), sym("mp"), sym("nblks")],
                    vec![sym("call-void"), "rt_w1d_sha256_blocks_scalar", sym("scratch"), sym("mp"), sym("nblks")]
                ],
                vec![sym("set!"), sym("pos"), vec![sym("shl"), sym("nblks"), 6]]
            ]
        ],
        vec![
            sym("let"),
            vec![
                vec![sym("rem"), sym("i64"), vec![sym("-"), sym("mlen"), sym("pos")]],
                vec![sym("mptr"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("+"), sym("mp"), sym("pos")]]]
            ],
            vec![
                sym("if"),
                vec![sym(">="), sym("rem"), 56],
                vec![
                    sym("progn"),
                    vec![
                        sym("$x3"),
                        sym("mblk"),
                        0,
                        vec![sym("load"), sym("i64"), sym("mptr"), 0],
                        8,
                        vec![sym("load"), sym("i64"), sym("mptr"), 8],
                        16,
                        vec![sym("load"), sym("i64"), sym("mptr"), 16],
                        24,
                        vec![sym("load"), sym("i64"), sym("mptr"), 24],
                        32,
                        vec![sym("load"), sym("i64"), sym("mptr"), 32],
                        40,
                        vec![sym("load"), sym("i64"), sym("mptr"), 40],
                        48,
                        vec![sym("load"), sym("i64"), sym("mptr"), 48],
                        56,
                        0
                    ],
                    vec![
                        sym("$x9"),
                        vec![sym("i"), 56],
                        vec![
                            sym("while"),
                            vec![sym("<"), sym("i"), sym("rem")],
                            vec![
                                sym("store"),
                                sym("i8"),
                                sym("mblk"),
                                sym("i"),
                                vec![sym("load"), sym("i8"), sym("mptr"), sym("i")]
                            ],
                            vec![sym("$x23"), sym("i"), 1]
                        ]
                    ],
                    vec![sym("$x4"), sym("mblk"), sym("rem"), 128],
                    vec![
                        sym("$x3"),
                        sym("mblk"),
                        64,
                        0,
                        72,
                        0,
                        80,
                        0,
                        88,
                        0,
                        96,
                        0,
                        104,
                        0,
                        112,
                        0,
                        120,
                        vec![sym("bswap64"), vec![sym("shl"), vec![sym("+"), 64, sym("mlen")], 3]]
                    ],
                    vec![
                        sym("$x12"),
                        sym("shani"),
                        vec![
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            2
                        ],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            2
                        ]
                    ]
                ],
                vec![
                    sym("$x9"),
                    vec![sym("i"), 0],
                    vec![
                        sym("while"),
                        vec![sym("<="), vec![sym("+"), sym("i"), 8], sym("rem")],
                        vec![
                            sym("store"),
                            sym("i64"),
                            sym("mblk"),
                            sym("i"),
                            vec![sym("load"), sym("i64"), sym("mptr"), sym("i")]
                        ],
                        vec![sym("$x23"), sym("i"), 8]
                    ],
                    vec![
                        sym("$x9"),
                        vec![sym("z"), sym("i")],
                        vec![
                            sym("while"),
                            vec![sym("<"), sym("z"), 56],
                            vec![sym("store"), sym("i64"), sym("mblk"), sym("z"), 0],
                            vec![sym("$x23"), sym("z"), 8]
                        ]
                    ],
                    vec![
                        sym("while"),
                        vec![sym("<"), sym("i"), sym("rem")],
                        vec![
                            sym("store"),
                            sym("i8"),
                            sym("mblk"),
                            sym("i"),
                            vec![sym("load"), sym("i8"), sym("mptr"), sym("i")]
                        ],
                        vec![sym("$x23"), sym("i"), 1]
                    ],
                    vec![sym("$x4"), sym("mblk"), sym("rem"), 128],
                    vec![
                        sym("store"),
                        sym("i64"),
                        sym("mblk"),
                        56,
                        vec![sym("bswap64"), vec![sym("shl"), vec![sym("+"), 64, sym("mlen")], 3]]
                    ],
                    vec![
                        sym("$x12"),
                        sym("shani"),
                        vec![
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            1
                        ],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            1
                        ]
                    ]
                ]
            ]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            32,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 0]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            36,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 4]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            40,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 8]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            44,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 12]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            48,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 16]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            52,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 20]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            56,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 24]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("scratch"),
            60,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 28]]
        ],
        vec![
            sym("let"),
            vec![
                vec![
                    sym("hcp"),
                    sym("ptr"),
                    vec![sym("i64->ptr"), vec![sym("val->i64"), vec![sym("data"), "rt_d_hmac_consts"]]]
                ]
            ],
            vec![
                sym("vstore"),
                vec![sym("vec"), sym("i8"), 16],
                sym("scratch"),
                64,
                vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("hcp"), 32]
            ],
            vec![
                sym("vstore"),
                vec![sym("vec"), sym("i8"), 16],
                sym("scratch"),
                80,
                vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("hcp"), 48]
            ]
        ],
        vec![
            sym("vstore"),
            vec![sym("vec"), sym("i8"), 16],
            sym("scratch"),
            0,
            vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("sptr"), 32]
        ],
        vec![
            sym("vstore"),
            vec![sym("vec"), sym("i8"), 16],
            sym("scratch"),
            16,
            vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("sptr"), 48]
        ],
        vec![
            sym("$x12"),
            sym("shani"),
            vec![
                sym("call-void"),
                "rt_sha256_blocks_shani",
                sym("scratch"),
                vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                1
            ],
            vec![
                sym("call-void"),
                "rt_w1d_sha256_blocks_scalar",
                sym("scratch"),
                vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                1
            ]
        ],
        vec![
            sym("let"),
            vec![vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("+"), sym("out_obj"), 16]]]],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                0,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 0]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                4,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 4]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                8,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 8]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                12,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 12]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                16,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 16]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                20,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 20]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                24,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 24]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                28,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), 28]]
            ]
        ],
        vec![
            sym("$x9"),
            vec![sym("base"), vec![sym("ptr->i64"), sym("scratch")], sym("wi"), 0],
            vec![
                sym("while"),
                vec![sym("<"), sym("wi"), 160],
                vec![
                    sym("store-rel"),
                    sym("i64"),
                    vec![sym("i64->ptr"), vec![sym("+"), sym("base"), sym("wi")]],
                    0,
                    0
                ],
                vec![sym("$x23"), sym("wi"), 8]
            ]
        ],
        vec![sym("fence")],
        vec![sym("ret"), vec![sym("i64->val"), vec![sym("or"), sym("out_obj"), 2]]]
    ]]]
}

/// Frameless tailcall entrypoint `bytes-hmac-sha256-mac(state64, msg) -> str(32)` plus error and GC-safe slow helpers.
// local
fn xa_air_rt_w1d_hmac_mac_builtin() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_hmac_sha256_bad_st",
            None,
            sym("->"),
            vec![sym("val")],
            vec![sym("attrs"), sym("noguard"), sym("noreturn")],
            vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_hmac_sha256_bad_st"]],
            vec![sym("ret"), vec![None]]
        ],
        vec![
            sym("routine"),
            "rt_w1d_hmac_sha256_mac_slow",
            vec![vec![sym("state64"), sym("val")], vec![sym("msg"), sym("val")]],
            sym("val"),
            vec![
                sym("if"),
                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                vec![
                    sym("call-void"),
                    "rt_w1d_sb_charge",
                    vec![
                        sym("+"),
                        2,
                        vec![sym("shr"), vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("msg")], 2], 8], 6]
                    ]
                ]
            ],
            vec![
                sym("let*"),
                vec![
                    vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 32]],
                    vec![
                        sym("$x2"),
                        sym("os"),
                        vec![sym("-"), vec![sym("val->i64"), sym("state64")], 2],
                        sym("om"),
                        vec![sym("-"), vec![sym("val->i64"), sym("msg")], 2],
                        sym("mlen"),
                        vec![sym("$x6"), sym("om"), 8],
                        sym("oo"),
                        vec![sym("-"), vec![sym("val->i64"), sym("out")], 2]
                    ]
                ],
                vec![
                    sym("tailcall"),
                    "rt_w1d_hmac_sha256_mac_raw",
                    vec![sym("+"), sym("os"), 16],
                    vec![sym("+"), sym("om"), 16],
                    sym("mlen"),
                    sym("oo")
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_hmac_sha256_mac",
            vec![vec![sym("state64"), sym("val")], vec![sym("msg"), sym("val")]],
            sym("val"),
            vec![
                sym("$x9"),
                vec![sym("ws"), vec![sym("val->i64"), sym("state64")], sym("wm"), vec![sym("val->i64"), sym("msg")]],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("ws"), 7], 2],
                        vec![sym("!="), vec![sym("and"), sym("wm"), 7], 2]
                    ],
                    "rt_w1d_err_not_str_val"
                ],
                vec![
                    sym("$x9"),
                    vec![sym("os0"), vec![sym("-"), sym("ws"), 2], sym("om0"), vec![sym("-"), sym("wm"), 2]],
                    vec![sym("$x16"), vec![sym("!="), vec![sym("$x6"), sym("os0"), 8], 64], "rt_w1d_hmac_sha256_bad_st"],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("hp0"),
                            vec![sym("hp-get")],
                            sym("lim"),
                            vec![sym("hl-get")],
                            sym("nxt"),
                            vec![sym("+"), sym("hp0"), 56]
                        ],
                        vec![
                            sym("$x16"),
                            vec![
                                sym("or"),
                                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                                vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                                vec![sym("u<"), sym("nxt"), sym("hp0")],
                                vec![sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_hmac_sha256_mac_slow",
                            sym("state64"),
                            sym("msg")
                        ],
                        vec![sym("hp-set"), sym("nxt")],
                        vec![
                            sym("let"),
                            vec![
                                vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]],
                                vec![sym("mlen0"), sym("i64"), vec![sym("$x6"), sym("om0"), 8]]
                            ],
                            vec![sym("$x3"), sym("op"), 0, 14352, 8, 32, 48, 0],
                            vec![
                                sym("tailcall"),
                                "rt_w1d_hmac_sha256_mac_raw",
                                vec![sym("+"), sym("os0"), 16],
                                vec![sym("+"), sym("om0"), 16],
                                sym("mlen0"),
                                sym("hp0")
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ]
}

/// Compress `nblks` 64-byte blocks starting from SHA-256 IV into raw 32-byte midstate `out_obj + 16`.
// local
fn xa_air_rt_w1d_sha256_midstate_routines() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_sha256_mid_bad_blk",
            None,
            sym("->"),
            vec![sym("val")],
            vec![sym("attrs"), sym("noguard"), sym("noreturn")],
            vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sha256_mid_bad_blk"]],
            vec![sym("ret"), vec![None]]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sha256_midstate_raw",
            vec![vec![sym("$x7"), sym("bp"), sym("nblks"), sym("out_obj")]],
            sym("val"),
            vec![
                sym("let*"),
                vec![
                    vec![
                        sym("h0p"),
                        sym("ptr"),
                        vec![sym("i64->ptr"), vec![sym("val->i64"), vec![sym("data"), "rt_d_sha_h0"]]]
                    ],
                    vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("+"), sym("out_obj"), 16]]],
                    vec![sym("shani"), sym("i64"), vec![sym("call"), "rt_w1d_sha256_hw_flag"]]
                ],
                vec![
                    sym("vstore"),
                    vec![sym("vec"), sym("i8"), 16],
                    sym("op"),
                    0,
                    vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("h0p"), 0]
                ],
                vec![
                    sym("vstore"),
                    vec![sym("vec"), sym("i8"), 16],
                    sym("op"),
                    16,
                    vec![sym("vload"), vec![sym("vec"), sym("i8"), 16], sym("h0p"), 16]
                ],
                vec![
                    sym("$x12"),
                    sym("shani"),
                    vec![sym("call-void"), "rt_sha256_blocks_shani", sym("op"), sym("bp"), sym("nblks")],
                    vec![sym("call-void"), "rt_w1d_sha256_blocks_scalar", sym("op"), sym("bp"), sym("nblks")]
                ],
                vec![sym("ret"), vec![sym("i64->val"), vec![sym("or"), sym("out_obj"), 2]]]
            ]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sha256_midstate_slow",
            vec![vec![sym("blk"), sym("val")]],
            sym("val"),
            vec![
                sym("if"),
                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                vec![
                    sym("call-void"),
                    "rt_w1d_sb_charge",
                    vec![sym("shr"), vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("blk")], 2], 8], 6]
                ]
            ],
            vec![
                sym("let*"),
                vec![
                    vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 32]],
                    vec![
                        sym("$x2"),
                        sym("ob"),
                        vec![sym("-"), vec![sym("val->i64"), sym("blk")], 2],
                        sym("nblks"),
                        vec![sym("shr"), vec![sym("$x6"), sym("ob"), 8], 6],
                        sym("oo"),
                        vec![sym("-"), vec![sym("val->i64"), sym("out")], 2]
                    ]
                ],
                vec![
                    sym("tailcall"),
                    "rt_w1d_sha256_midstate_raw",
                    vec![sym("+"), sym("ob"), 16],
                    sym("nblks"),
                    sym("oo")
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_sha256_midstate",
            vec![vec![sym("blk"), sym("val")]],
            sym("val"),
            vec![
                sym("$x9"),
                vec![sym("wb"), vec![sym("val->i64"), sym("blk")]],
                vec![sym("$x16"), vec![sym("!="), vec![sym("and"), sym("wb"), 7], 2], "rt_w1d_err_not_str_val"],
                vec![
                    sym("$x8"),
                    vec![sym("ob"), vec![sym("-"), sym("wb"), 2], sym("blen"), vec![sym("$x6"), sym("ob"), 8]],
                    vec![
                        sym("$x16"),
                        vec![
                            sym("or"),
                            vec![sym("<="), sym("blen"), 0],
                            vec![sym("!="), vec![sym("and"), sym("blen"), 63], 0]
                        ],
                        "rt_w1d_sha256_mid_bad_blk"
                    ],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("hp0"),
                            vec![sym("hp-get")],
                            sym("lim"),
                            vec![sym("hl-get")],
                            sym("nxt"),
                            vec![sym("+"), sym("hp0"), 56]
                        ],
                        vec![
                            sym("$x16"),
                            vec![
                                sym("or"),
                                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                                vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                                vec![sym("u<"), sym("nxt"), sym("hp0")],
                                vec![sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_sha256_midstate_slow",
                            sym("blk")
                        ],
                        vec![sym("hp-set"), sym("nxt")],
                        vec![
                            sym("let"),
                            vec![vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]]],
                            vec![sym("$x3"), sym("op"), 0, 14352, 8, 32, 48, 0],
                            vec![
                                sym("tailcall"),
                                "rt_w1d_sha256_midstate_raw",
                                vec![sym("+"), sym("ob"), 16],
                                vec![sym("shr"), sym("blen"), 6],
                                sym("hp0")
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ]
}

/// Finalize SHA-256 from precomputed 32-byte midstate over `hdr || span[mp_i64..mp_i64+mlen)` with total byte length
/// `pfx + len(hdr) + mlen`, writing `out_len` (`1..32`) bytes into `out_obj + 16` and scrubbing stack scratch.
// local
fn xa_air_rt_w1d_sha256_from_mid_raw_routine() -> Val {
    vec![vec![sym("routine"), "rt_w1d_sha256_from_mid_raw", vec![
        vec![
            sym("$x7"),
            sym("st_p"),
            sym("hdr_obj"),
            sym("mp_i64"),
            sym("mlen"),
            sym("pfx"),
            sym("out_obj")
        ]
    ], sym("val"), vec![sym("let*"), vec![
        vec![sym("scratch"), sym("ptr"), vec![sym("alloca"), 160]],
        vec![sym("mblk"), sym("ptr"), vec![sym("ptr+"), sym("scratch"), 32]],
        vec![sym("sptr"), sym("ptr"), vec![sym("i64->ptr"), sym("st_p")]],
        vec![sym("hp"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("+"), sym("hdr_obj"), 16]]],
        vec![sym("hlen"), sym("i64"), vec![sym("$x6"), sym("hdr_obj"), 8]],
        vec![sym("mp"), sym("ptr"), vec![sym("i64->ptr"), sym("mp_i64")]],
        vec![
            sym("$x2"),
            sym("olen"),
            vec![sym("$x6"), sym("out_obj"), 8],
            sym("tot_tail"),
            vec![sym("+"), sym("hlen"), sym("mlen")],
            sym("tot_bits_be"),
            vec![sym("bswap64"), vec![sym("shl"), vec![sym("+"), sym("pfx"), sym("tot_tail")], 3]],
            sym("shani"),
            vec![sym("call"), "rt_w1d_sha256_hw_flag"],
            sym("wipe_n"),
            96
        ]
    ], vec![
        sym("$x3"),
        sym("scratch"),
        0,
        vec![sym("load"), sym("i64"), sym("sptr"), 0],
        8,
        vec![sym("load"), sym("i64"), sym("sptr"), 8],
        16,
        vec![sym("load"), sym("i64"), sym("sptr"), 16],
        24,
        vec![sym("load"), sym("i64"), sym("sptr"), 24]
    ], vec![sym("if"), vec![sym("<"), sym("tot_tail"), 56], vec![
        sym("progn"),
        vec![sym("$x3"), sym("mblk"), 0, 0, 8, 0, 16, 0, 24, 0, 32, 0, 40, 0, 48, 0],
        vec![
            sym("$x9"),
            vec![sym("i"), 0],
            vec![
                sym("while"),
                vec![sym("<="), vec![sym("+"), sym("i"), 8], sym("hlen")],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("mblk"),
                    sym("i"),
                    vec![sym("load"), sym("i64"), sym("hp"), sym("i")]
                ],
                vec![sym("$x23"), sym("i"), 8]
            ],
            vec![
                sym("while"),
                vec![sym("<"), sym("i"), sym("hlen")],
                vec![
                    sym("store"),
                    sym("i8"),
                    sym("mblk"),
                    sym("i"),
                    vec![sym("load"), sym("i8"), sym("hp"), sym("i")]
                ],
                vec![sym("$x23"), sym("i"), 1]
            ]
        ],
        vec![
            sym("let"),
            vec![
                vec![sym("j"), sym("i64"), 0],
                vec![sym("dst"), sym("ptr"), vec![sym("ptr+"), sym("mblk"), sym("hlen")]]
            ],
            vec![
                sym("while"),
                vec![sym("<="), vec![sym("+"), sym("j"), 8], sym("mlen")],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("dst"),
                    sym("j"),
                    vec![sym("load"), sym("i64"), sym("mp"), sym("j")]
                ],
                vec![sym("$x23"), sym("j"), 8]
            ],
            vec![
                sym("while"),
                vec![sym("<"), sym("j"), sym("mlen")],
                vec![
                    sym("store"),
                    sym("i8"),
                    sym("dst"),
                    sym("j"),
                    vec![sym("load"), sym("i8"), sym("mp"), sym("j")]
                ],
                vec![sym("$x23"), sym("j"), 1]
            ]
        ],
        vec![sym("$x4"), sym("mblk"), sym("tot_tail"), 128],
        vec![sym("store"), sym("i64"), sym("mblk"), 56, sym("tot_bits_be")],
        vec![
            sym("$x12"),
            sym("shani"),
            vec![
                sym("call-void"),
                "rt_sha256_blocks_shani",
                sym("scratch"),
                vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                1
            ],
            vec![
                sym("call-void"),
                "rt_w1d_sha256_blocks_scalar",
                sym("scratch"),
                vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                1
            ]
        ]
    ], vec![
        sym("$x9"),
        vec![sym("fill"), 0, sym("hpos"), 0, sym("mpos"), 0],
        vec![sym("set!"), sym("wipe_n"), 160],
        vec![
            sym("if"),
            vec![sym(">="), sym("hlen"), 64],
            vec![
                sym("$x9"),
                vec![sym("nb"), vec![sym("shr"), sym("hlen"), 6]],
                vec![
                    sym("$x12"),
                    sym("shani"),
                    vec![
                        sym("call-void"),
                        "rt_sha256_blocks_shani",
                        sym("scratch"),
                        vec![sym("+"), sym("hdr_obj"), 16],
                        sym("nb")
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sha256_blocks_scalar",
                        sym("scratch"),
                        vec![sym("+"), sym("hdr_obj"), 16],
                        sym("nb")
                    ]
                ],
                vec![sym("set!"), sym("hpos"), vec![sym("shl"), sym("nb"), 6]]
            ]
        ],
        vec![
            sym("let"),
            vec![
                vec![sym("hrem"), sym("i64"), vec![sym("-"), sym("hlen"), sym("hpos")]],
                vec![sym("hsrc"), sym("ptr"), vec![sym("ptr+"), sym("hp"), sym("hpos")]],
                vec![sym("hi"), sym("i64"), 0]
            ],
            vec![
                sym("while"),
                vec![sym("<"), sym("hi"), sym("hrem")],
                vec![
                    sym("store"),
                    sym("i8"),
                    sym("mblk"),
                    sym("hi"),
                    vec![sym("load"), sym("i8"), sym("hsrc"), sym("hi")]
                ],
                vec![sym("$x23"), sym("hi"), 1]
            ],
            vec![sym("set!"), sym("fill"), sym("hrem")]
        ],
        vec![
            sym("if"),
            vec![sym(">"), sym("fill"), 0],
            vec![
                sym("$x9"),
                vec![sym("need"), vec![sym("-"), 64, sym("fill")]],
                vec![
                    sym("if"),
                    vec![sym(">="), sym("mlen"), sym("need")],
                    vec![
                        sym("let"),
                        vec![
                            vec![sym("k"), sym("i64"), 0],
                            vec![sym("dst"), sym("ptr"), vec![sym("ptr+"), sym("mblk"), sym("fill")]]
                        ],
                        vec![
                            sym("while"),
                            vec![sym("<"), sym("k"), sym("need")],
                            vec![
                                sym("store"),
                                sym("i8"),
                                sym("dst"),
                                sym("k"),
                                vec![sym("load"), sym("i8"), sym("mp"), sym("k")]
                            ],
                            vec![sym("$x23"), sym("k"), 1]
                        ],
                        vec![
                            sym("$x12"),
                            sym("shani"),
                            vec![
                                sym("call-void"),
                                "rt_sha256_blocks_shani",
                                sym("scratch"),
                                vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                                1
                            ],
                            vec![
                                sym("call-void"),
                                "rt_w1d_sha256_blocks_scalar",
                                sym("scratch"),
                                vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                                1
                            ]
                        ],
                        vec![sym("$x10"), sym("fill"), 0, sym("mpos"), sym("need")]
                    ],
                    vec![
                        sym("let"),
                        vec![
                            vec![sym("k"), sym("i64"), 0],
                            vec![sym("dst"), sym("ptr"), vec![sym("ptr+"), sym("mblk"), sym("fill")]]
                        ],
                        vec![
                            sym("while"),
                            vec![sym("<"), sym("k"), sym("mlen")],
                            vec![
                                sym("store"),
                                sym("i8"),
                                sym("dst"),
                                sym("k"),
                                vec![sym("load"), sym("i8"), sym("mp"), sym("k")]
                            ],
                            vec![sym("$x23"), sym("k"), 1]
                        ],
                        vec![sym("$x23"), sym("fill"), sym("mlen")],
                        vec![sym("set!"), sym("mpos"), sym("mlen")]
                    ]
                ]
            ]
        ],
        vec![
            sym("if"),
            vec![sym(">="), vec![sym("-"), sym("mlen"), sym("mpos")], 64],
            vec![
                sym("$x9"),
                vec![sym("nb"), vec![sym("shr"), vec![sym("-"), sym("mlen"), sym("mpos")], 6]],
                vec![
                    sym("$x12"),
                    sym("shani"),
                    vec![
                        sym("call-void"),
                        "rt_sha256_blocks_shani",
                        sym("scratch"),
                        vec![sym("+"), sym("mp_i64"), sym("mpos")],
                        sym("nb")
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sha256_blocks_scalar",
                        sym("scratch"),
                        vec![sym("+"), sym("mp_i64"), sym("mpos")],
                        sym("nb")
                    ]
                ],
                vec![sym("$x23"), sym("mpos"), vec![sym("shl"), sym("nb"), 6]]
            ]
        ],
        vec![
            sym("let"),
            vec![
                vec![sym("mrem"), sym("i64"), vec![sym("-"), sym("mlen"), sym("mpos")]],
                vec![sym("msrc"), sym("ptr"), vec![sym("ptr+"), sym("mp"), sym("mpos")]],
                vec![sym("mi"), sym("i64"), 0]
            ],
            vec![
                sym("while"),
                vec![sym("<"), sym("mi"), sym("mrem")],
                vec![
                    sym("store"),
                    sym("i8"),
                    sym("mblk"),
                    vec![sym("+"), sym("fill"), sym("mi")],
                    vec![sym("load"), sym("i8"), sym("msrc"), sym("mi")]
                ],
                vec![sym("$x23"), sym("mi"), 1]
            ],
            vec![sym("$x23"), sym("fill"), sym("mrem")]
        ],
        vec![sym("$x4"), sym("mblk"), sym("fill"), 128],
        vec![
            sym("$x9"),
            vec![sym("zi"), vec![sym("+"), sym("fill"), 1]],
            vec![
                sym("if"),
                vec![sym(">="), sym("fill"), 56],
                vec![
                    sym("progn"),
                    vec![
                        sym("while"),
                        vec![sym("<"), sym("zi"), 120],
                        vec![sym("$x4"), sym("mblk"), sym("zi"), 0],
                        vec![sym("$x23"), sym("zi"), 1]
                    ],
                    vec![sym("store"), sym("i64"), sym("mblk"), 120, sym("tot_bits_be")],
                    vec![
                        sym("$x12"),
                        sym("shani"),
                        vec![
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            2
                        ],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            2
                        ]
                    ]
                ],
                vec![
                    sym("progn"),
                    vec![
                        sym("while"),
                        vec![sym("<"), sym("zi"), 56],
                        vec![sym("$x4"), sym("mblk"), sym("zi"), 0],
                        vec![sym("$x23"), sym("zi"), 1]
                    ],
                    vec![sym("store"), sym("i64"), sym("mblk"), 56, sym("tot_bits_be")],
                    vec![
                        sym("$x12"),
                        sym("shani"),
                        vec![
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            1
                        ],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            vec![sym("+"), vec![sym("ptr->i64"), sym("scratch")], 32],
                            1
                        ]
                    ]
                ]
            ]
        ]
    ]], vec![
        sym("let"),
        vec![
            vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("+"), sym("out_obj"), 16]]],
            vec![sym("wi"), sym("i64"), 0]
        ],
        vec![
            sym("while"),
            vec![sym("<="), vec![sym("+"), sym("wi"), 4], sym("olen")],
            vec![
                sym("store"),
                sym("i32"),
                sym("op"),
                sym("wi"),
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), sym("wi")]]
            ],
            vec![sym("$x23"), sym("wi"), 4]
        ],
        vec![
            sym("$x11"),
            vec![sym("<"), sym("wi"), sym("olen")],
            vec![
                sym("store"),
                sym("i32"),
                sym("mblk"),
                0,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("scratch"), sym("wi")]]
            ],
            vec![
                sym("$x9"),
                vec![sym("bi"), 0, sym("rem"), vec![sym("-"), sym("olen"), sym("wi")]],
                vec![
                    sym("while"),
                    vec![sym("<"), sym("bi"), sym("rem")],
                    vec![
                        sym("store"),
                        sym("i8"),
                        sym("op"),
                        vec![sym("+"), sym("wi"), sym("bi")],
                        vec![sym("load"), sym("i8"), sym("mblk"), sym("bi")]
                    ],
                    vec![sym("$x23"), sym("bi"), 1]
                ]
            ]
        ]
    ], vec![
        sym("$x9"),
        vec![sym("base"), vec![sym("ptr->i64"), sym("scratch")], sym("zi"), 0],
        vec![
            sym("while"),
            vec![sym("<"), sym("zi"), sym("wipe_n")],
            vec![
                sym("store-rel"),
                sym("i64"),
                vec![sym("i64->ptr"), vec![sym("+"), sym("base"), sym("zi")]],
                0,
                0
            ],
            vec![sym("$x23"), sym("zi"), 8]
        ]
    ], vec![sym("fence")], vec![sym("ret"), vec![sym("i64->val"), vec![sym("or"), sym("out_obj"), 2]]]]]]
}

/// Frameless tailcall entrypoint `bytes-sha256-from-midstate(st32, hdr, msg, prefix_bytes, out_len)` plus slow/error helpers.
// local
fn xa_air_rt_w1d_sha256_from_mid_builtin() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_sha256_mid_bad_arg",
            None,
            sym("->"),
            vec![sym("val")],
            vec![sym("attrs"), sym("noguard"), sym("noreturn")],
            vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sha256_mid_bad_arg"]],
            vec![sym("ret"), vec![None]]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sha256_from_mid_slow",
            vec![
                vec![sym("st32"), sym("val")],
                vec![sym("hdr"), sym("val")],
                vec![sym("msg"), sym("val")],
                vec![sym("pfx_v"), sym("val")],
                vec![sym("olen_v"), sym("val")]
            ],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("pfx"),
                    vec![sym("sar"), vec![sym("val->i64"), sym("pfx_v")], 3],
                    sym("olen"),
                    vec![sym("sar"), vec![sym("val->i64"), sym("olen_v")], 3]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                    vec![
                        sym("$x9"),
                        vec![
                            sym("hl"),
                            vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("hdr")], 2], 8],
                            sym("ml"),
                            vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("msg")], 2], 8]
                        ],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sb_charge",
                            vec![sym("+"), 1, vec![sym("shr"), vec![sym("+"), vec![sym("+"), sym("hl"), sym("ml")], 8], 6]]
                        ]
                    ]
                ],
                vec![
                    sym("let*"),
                    vec![
                        vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", sym("olen")]],
                        vec![
                            sym("$x2"),
                            sym("os"),
                            vec![sym("-"), vec![sym("val->i64"), sym("st32")], 2],
                            sym("oh"),
                            vec![sym("-"), vec![sym("val->i64"), sym("hdr")], 2],
                            sym("om"),
                            vec![sym("-"), vec![sym("val->i64"), sym("msg")], 2],
                            sym("ml"),
                            vec![sym("$x6"), sym("om"), 8],
                            sym("oo"),
                            vec![sym("-"), vec![sym("val->i64"), sym("out")], 2]
                        ]
                    ],
                    vec![
                        sym("tailcall"),
                        "rt_w1d_sha256_from_mid_raw",
                        vec![sym("+"), sym("os"), 16],
                        sym("oh"),
                        vec![sym("+"), sym("om"), 16],
                        sym("ml"),
                        sym("pfx"),
                        sym("oo")
                    ]
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_sha256_from_midstate",
            vec![
                vec![sym("st32"), sym("val")],
                vec![sym("hdr"), sym("val")],
                vec![sym("msg"), sym("val")],
                vec![sym("pfx_v"), sym("val")],
                vec![sym("olen_v"), sym("val")]
            ],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("ws"),
                    vec![sym("val->i64"), sym("st32")],
                    sym("wh"),
                    vec![sym("val->i64"), sym("hdr")],
                    sym("wm"),
                    vec![sym("val->i64"), sym("msg")],
                    sym("wp"),
                    vec![sym("val->i64"), sym("pfx_v")],
                    sym("wo"),
                    vec![sym("val->i64"), sym("olen_v")]
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("ws"), 7], 2],
                        vec![sym("!="), vec![sym("and"), sym("wh"), 7], 2],
                        vec![sym("!="), vec![sym("and"), sym("wm"), 7], 2]
                    ],
                    "rt_w1d_err_not_str_val"
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("wp"), 7], 0],
                        vec![sym("!="), vec![sym("and"), sym("wo"), 7], 0]
                    ],
                    "rt_w1d_err_not_num_val"
                ],
                vec![
                    sym("$x8"),
                    vec![
                        sym("os0"),
                        vec![sym("-"), sym("ws"), 2],
                        sym("oh0"),
                        vec![sym("-"), sym("wh"), 2],
                        sym("om0"),
                        vec![sym("-"), sym("wm"), 2],
                        sym("pfx"),
                        vec![sym("sar"), sym("wp"), 3],
                        sym("olen"),
                        vec![sym("sar"), sym("wo"), 3],
                        sym("hlen"),
                        vec![sym("$x6"), sym("oh0"), 8],
                        sym("mlen"),
                        vec![sym("$x6"), sym("om0"), 8]
                    ],
                    vec![
                        sym("$x16"),
                        vec![
                            sym("or"),
                            vec![sym("!="), vec![sym("$x6"), sym("os0"), 8], 32],
                            vec![sym("<"), sym("pfx"), 0],
                            vec![sym("!="), vec![sym("and"), sym("pfx"), 63], 0],
                            vec![sym(">"), sym("pfx"), 72057594037927936],
                            vec![sym("<"), sym("olen"), 1],
                            vec![sym(">"), sym("olen"), 32],
                            vec![sym(">"), vec![sym("+"), sym("hlen"), sym("mlen")], 536870912]
                        ],
                        "rt_w1d_sha256_mid_bad_arg"
                    ],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("totb"),
                            vec![sym("and"), vec![sym("+"), sym("olen"), 24], -8],
                            sym("hp0"),
                            vec![sym("hp-get")],
                            sym("lim"),
                            vec![sym("hl-get")],
                            sym("nxt"),
                            vec![sym("+"), sym("hp0"), sym("totb")]
                        ],
                        vec![
                            sym("$x16"),
                            vec![
                                sym("or"),
                                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                                vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                                vec![sym("u<"), sym("nxt"), sym("hp0")],
                                vec![sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_sha256_from_mid_slow",
                            sym("st32"),
                            sym("hdr"),
                            sym("msg"),
                            sym("pfx_v"),
                            sym("olen_v")
                        ],
                        vec![sym("hp-set"), sym("nxt")],
                        vec![
                            sym("let"),
                            vec![vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]]],
                            vec![
                                sym("$x3"),
                                sym("op"),
                                0,
                                vec![sym("or"), vec![sym("shl"), sym("totb"), 8], 16],
                                8,
                                sym("olen")
                            ],
                            vec![sym("store"), sym("i64"), vec![sym("i64->ptr"), sym("nxt")], -8, 0],
                            vec![
                                sym("tailcall"),
                                "rt_w1d_sha256_from_mid_raw",
                                vec![sym("+"), sym("os0"), 16],
                                sym("oh0"),
                                vec![sym("+"), sym("om0"), 16],
                                sym("mlen"),
                                sym("pfx"),
                                sym("hp0")
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ]
}

/// Frameless tailcall entrypoint `bytes-sha256-slice(hdr, data, off, slen) -> str(32)` computing zero-copy
/// SHA-256(hdr || data[off..off+slen)) via the shared SHA-NI / scalar streaming core.
// local
fn xa_air_rt_w1d_sha256_slice_builtin() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_sha256_slice_bad_arg",
            None,
            sym("->"),
            vec![sym("val")],
            vec![sym("attrs"), sym("noguard"), sym("noreturn")],
            vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sha256_slice_bad_arg"]],
            vec![sym("ret"), vec![None]]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sha256_slice_slow",
            vec![
                vec![sym("hdr"), sym("val")],
                vec![sym("data"), sym("val")],
                vec![sym("off_v"), sym("val")],
                vec![sym("slen_v"), sym("val")]
            ],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("off"),
                    vec![sym("sar"), vec![sym("val->i64"), sym("off_v")], 3],
                    sym("slen"),
                    vec![sym("sar"), vec![sym("val->i64"), sym("slen_v")], 3]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                    vec![
                        sym("$x9"),
                        vec![sym("hl"), vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("hdr")], 2], 8]],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sb_charge",
                            vec![sym("+"), 1, vec![sym("shr"), vec![sym("+"), vec![sym("+"), sym("hl"), sym("slen")], 8], 6]]
                        ]
                    ]
                ],
                vec![
                    sym("let*"),
                    vec![
                        vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 32]],
                        vec![
                            sym("$x2"),
                            sym("oh"),
                            vec![sym("-"), vec![sym("val->i64"), sym("hdr")], 2],
                            sym("od"),
                            vec![sym("-"), vec![sym("val->i64"), sym("data")], 2],
                            sym("oo"),
                            vec![sym("-"), vec![sym("val->i64"), sym("out")], 2]
                        ]
                    ],
                    vec![
                        sym("tailcall"),
                        "rt_w1d_sha256_from_mid_raw",
                        vec![sym("val->i64"), vec![sym("data"), "rt_d_sha_h0"]],
                        sym("oh"),
                        vec![sym("+"), vec![sym("+"), sym("od"), 16], sym("off")],
                        sym("slen"),
                        0,
                        sym("oo")
                    ]
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_sha256_slice",
            vec![
                vec![sym("hdr"), sym("val")],
                vec![sym("data"), sym("val")],
                vec![sym("off_v"), sym("val")],
                vec![sym("slen_v"), sym("val")]
            ],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("wh"),
                    vec![sym("val->i64"), sym("hdr")],
                    sym("wd"),
                    vec![sym("val->i64"), sym("data")],
                    sym("wo"),
                    vec![sym("val->i64"), sym("off_v")],
                    sym("wl"),
                    vec![sym("val->i64"), sym("slen_v")]
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("wh"), 7], 2],
                        vec![sym("!="), vec![sym("and"), sym("wd"), 7], 2]
                    ],
                    "rt_w1d_err_not_str_val"
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("wo"), 7], 0],
                        vec![sym("!="), vec![sym("and"), sym("wl"), 7], 0]
                    ],
                    "rt_w1d_err_not_num_val"
                ],
                vec![
                    sym("$x8"),
                    vec![
                        sym("oh0"),
                        vec![sym("-"), sym("wh"), 2],
                        sym("od0"),
                        vec![sym("-"), sym("wd"), 2],
                        sym("off"),
                        vec![sym("sar"), sym("wo"), 3],
                        sym("slen"),
                        vec![sym("sar"), sym("wl"), 3],
                        sym("hlen"),
                        vec![sym("$x6"), sym("oh0"), 8],
                        sym("dlen"),
                        vec![sym("$x6"), sym("od0"), 8]
                    ],
                    vec![
                        sym("$x16"),
                        vec![
                            sym("or"),
                            vec![sym("<"), sym("off"), 0],
                            vec![sym("<"), sym("slen"), 0],
                            vec![sym(">"), sym("off"), sym("dlen")],
                            vec![sym(">"), sym("slen"), vec![sym("-"), sym("dlen"), sym("off")]],
                            vec![sym(">"), vec![sym("+"), sym("hlen"), sym("slen")], 536870912]
                        ],
                        "rt_w1d_sha256_slice_bad_arg"
                    ],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("hp0"),
                            vec![sym("hp-get")],
                            sym("lim"),
                            vec![sym("hl-get")],
                            sym("nxt"),
                            vec![sym("+"), sym("hp0"), 56]
                        ],
                        vec![
                            sym("$x16"),
                            vec![
                                sym("or"),
                                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                                vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                                vec![sym("u<"), sym("nxt"), sym("hp0")],
                                vec![sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_sha256_slice_slow",
                            sym("hdr"),
                            sym("data"),
                            sym("off_v"),
                            sym("slen_v")
                        ],
                        vec![sym("hp-set"), sym("nxt")],
                        vec![
                            sym("let"),
                            vec![vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]]],
                            vec![sym("$x3"), sym("op"), 0, 14352, 8, 32, 48, 0],
                            vec![
                                sym("tailcall"),
                                "rt_w1d_sha256_from_mid_raw",
                                vec![sym("val->i64"), vec![sym("data"), "rt_d_sha_h0"]],
                                sym("oh0"),
                                vec![sym("+"), vec![sym("+"), sym("od0"), 16], sym("off")],
                                sym("slen"),
                                0,
                                sym("hp0")
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ]
}

/// Sharded MADV_DONTDUMP cache acquisition and rollback helpers for QUIC v1 packet protection SecretSlots.
/// Bundle layout in SecretSlot `h`: `aead_key(16/32) || iv(12) || hp_key(16/32)` (44 B suite 1, 76 B suites 2..3).
// local
fn xa_air_rt_w1d_sslot_quic_cache() -> Val {
    vec![vec![
        sym("routine"),
        "rt_w1d_sslot_gcm_abort",
        vec![vec![sym("ep"), sym("i64")]],
        sym("->"),
        None,
        vec![sym("attrs"), sym("noguard")],
        vec![sym("$x13"), sym("ep"), vec![sym("ret")]],
        vec![
            sym("let"),
            vec![vec![sym("e"), sym("ptr"), vec![sym("i64->ptr"), sym("ep")]]],
            vec![sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
            vec![sym("store-rel"), sym("i64"), sym("e"), 0, 0],
            vec![sym("store-rel"), sym("i64"), sym("e"), 16, 0],
            vec![
                sym("$x9"),
                vec![sym("u"), vec![sym("-"), vec![sym("load"), sym("i64"), sym("e"), 32], 1]],
                vec![sym("store"), sym("i64"), sym("e"), 32, sym("u")],
                vec![sym("$x13"), sym("u"), vec![sym("call-void"), "rt_w1d_sslot_ent_zero", sym("e")]]
            ],
            vec![sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
        ]
    ], vec![sym("routine"), "rt_w1d_sslot_quic_acquire", vec![
        vec![sym("$x7"), sym("h"), sym("suite"), sym("fl")],
        vec![sym("rawbuf"), sym("ptr")],
        vec![sym("info"), sym("ptr")]
    ], sym("i64"), vec![sym("$x3"), sym("info"), 0, 0, 8, 0, 16, 0], vec![sym("$x14"), vec![sym("<="), sym("h"), 0], -1], vec![sym("let*"), vec![
        vec![
            sym("$x2"),
            sym("kl"),
            vec![sym("if"), vec![sym("=="), sym("suite"), 1], 16, 32],
            sym("want"),
            vec![sym("+"), vec![sym("+"), sym("kl"), 12], sym("kl")],
            sym("calg"),
            vec![sym("+"), 30, sym("suite")],
            sym("idx"),
            vec![sym("and"), sym("h"), 4095],
            sym("gen"),
            vec![sym("shr"), sym("h"), 12]
        ],
        vec![sym("hdr"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("call"), "rt_w1d_sslot_hdr"]]],
        vec![
            sym("$x2"),
            sym("tbl"),
            vec![sym("load-acq"), sym("i64"), sym("hdr"), 8],
            sym("hasc"),
            0,
            sym("x64p"),
            0
        ]
    ], vec![
        sym("impl"),
        vec![sym("x86-64"), vec![sym("progn"), vec![sym("$x10"), sym("hasc"), 1, sym("x64p"), 1]]],
        vec![sym("aarch64"), vec![sym("set!"), sym("hasc"), 1]],
        vec![sym("portable"), vec![sym("set!"), sym("hasc"), 0]]
    ], vec![
        sym("$x14"),
        vec![sym("or"), vec![sym("<="), sym("gen"), 0], vec![sym("=="), sym("tbl"), 0]],
        -1
    ], vec![sym("let"), vec![
        vec![
            sym("sp"),
            sym("ptr"),
            vec![sym("i64->ptr"), vec![sym("+"), sym("tbl"), vec![sym("shl"), sym("idx"), 7]]]
        ]
    ], vec![sym("if"), vec![
        sym("and"),
        vec![sym("or"), vec![sym("=="), sym("suite"), 1], vec![sym("=="), sym("suite"), 2]],
        vec![
            sym("and"),
            vec![sym("!="), sym("hasc"), 0],
            vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0]
        ]
    ], vec![sym("$x8"), vec![
        sym("c0"),
        vec![sym("load-acq"), sym("i64"), sym("hdr"), 32],
        sym("ctbl"),
        vec![sym("$x12"), sym("c0"), sym("c0"), vec![sym("call"), "rt_w1d_sslot_gcm_table"]]
    ], vec![sym("$x12"), sym("ctbl"), vec![
        sym("$x9"),
        vec![sym("sh"), 0, sym("st_p"), 1, sym("k"), 0],
        vec![
            sym("impl"),
            vec![sym("wasm32"), vec![sym("progn")]],
            vec![
                sym("portable"),
                vec![
                    sym("$x9"),
                    vec![sym("b"), vec![sym("tc-load"), sym("base")]],
                    vec![
                        sym("set!"),
                        sym("sh"),
                        vec![sym("and"), vec![sym("+"), vec![sym("shr"), sym("b"), 14], vec![sym("shr"), sym("b"), 18]], 15]
                    ]
                ],
                vec![
                    sym("$x15"),
                    vec![sym("!="), vec![sym("$x6"), vec![sym("sym-addr"), "rt_multicore_active"], 0], 0],
                    sym("st_p"),
                    0
                ]
            ]
        ],
        vec![
            sym("$x9"),
            vec![sym("sbase"), vec![sym("+"), sym("ctbl"), vec![sym("shl"), sym("sh"), 15]]],
            vec![
                sym("while"),
                vec![sym("<"), sym("k"), 4],
                vec![
                    sym("let*"),
                    vec![
                        vec![
                            sym("ep"),
                            sym("i64"),
                            vec![
                                sym("+"),
                                sym("sbase"),
                                vec![
                                    sym("shl"),
                                    vec![sym("and"), vec![sym("+"), vec![sym("+"), sym("h"), sym("calg")], sym("k")], 15],
                                    11
                                ]
                            ]
                        ],
                        vec![sym("e"), sym("ptr"), vec![sym("i64->ptr"), sym("ep")]]
                    ],
                    vec![
                        sym("if"),
                        vec![
                            sym("and"),
                            vec![sym("=="), vec![sym("load-acq"), sym("i64"), sym("e"), 0], sym("h")],
                            vec![
                                sym("and"),
                                vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 8], sym("calg")],
                                vec![
                                    sym("and"),
                                    vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 24], sym("fl")],
                                    vec![sym("=="), vec![sym("load-acq"), sym("i64"), sym("e"), 16], 2]
                                ]
                            ]
                        ],
                        vec![
                            sym("$x12"),
                            sym("st_p"),
                            vec![
                                sym("if"),
                                vec![sym("=="), vec![sym("load"), sym("i64"), sym("sp"), 0], sym("gen")],
                                vec![sym("progn"), vec![sym("$x3"), sym("info"), 0, sym("ep"), 8, 2], vec![sym("ret"), 1]],
                                vec![sym("ret"), -1]
                            ],
                            vec![
                                sym("progn"),
                                vec![sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
                                vec![
                                    sym("if"),
                                    vec![
                                        sym("and"),
                                        vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 0], sym("h")],
                                        vec![sym("and"), vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 8], sym("calg")], vec![sym("and"), vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 24], sym("fl")], vec![sym("=="), vec![sym("load-acq"), sym("i64"), sym("e"), 16], 2]]]
                                    ],
                                    vec![
                                        sym("if"),
                                        vec![sym("=="), vec![sym("load-acq"), sym("i64"), sym("sp"), 0], sym("gen")],
                                        vec![sym("progn"), vec![sym("store"), sym("i64"), sym("e"), 32, vec![sym("+"), vec![sym("load"), sym("i64"), sym("e"), 32], 1]], vec![sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")], vec![sym("$x3"), sym("info"), 0, sym("ep"), 8, 2], vec![sym("ret"), 1]],
                                        vec![sym("progn"), vec![sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")], vec![sym("ret"), -1]]
                                    ]
                                ],
                                vec![sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
                            ]
                        ]
                    ]
                ],
                vec![sym("$x23"), sym("k"), 1]
            ],
            vec![
                sym("$x14"),
                vec![sym("!="), vec![sym("call"), "rt_w1d_sslot_meta_len", sym("h")], sym("want")],
                -1
            ],
            vec![sym("call-void"), "rt_w1d_sslot_mark_shard", sym("sh")],
            vec![sym("set!"), sym("k"), 0],
            vec![
                sym("while"),
                vec![sym("<"), sym("k"), 4],
                vec![
                    sym("let*"),
                    vec![
                        vec![
                            sym("ep"),
                            sym("i64"),
                            vec![
                                sym("+"),
                                sym("sbase"),
                                vec![
                                    sym("shl"),
                                    vec![sym("and"), vec![sym("+"), vec![sym("+"), sym("h"), sym("calg")], sym("k")], 15],
                                    11
                                ]
                            ]
                        ],
                        vec![sym("e"), sym("ptr"), vec![sym("i64->ptr"), sym("ep")]]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("=="), vec![sym("load-acq"), sym("i64"), sym("e"), 32], 0],
                        vec![sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
                        vec![
                            sym("$x13"),
                            vec![sym("load"), sym("i64"), sym("e"), 32],
                            vec![
                                sym("$x9"),
                                vec![sym("got"), vec![sym("call"), "rt_w1d_sslot_read", sym("h"), sym("rawbuf")]],
                                vec![
                                    sym("if"),
                                    vec![
                                        sym("and"),
                                        vec![sym("=="), sym("got"), sym("want")],
                                        vec![sym("=="), vec![sym("load-acq"), sym("i64"), sym("sp"), 0], sym("gen")]
                                    ],
                                    vec![
                                        sym("progn"),
                                        vec![sym("$x12"), vec![sym("load"), sym("i64"), sym("e"), 16], vec![sym("call-void"), "rt_w1d_sslot_ent_zero", sym("e")]],
                                        vec![sym("$x3"), sym("e"), 8, sym("calg"), 24, sym("fl"), 32, 1],
                                        vec![sym("memcpy"), vec![sym("ptr+"), sym("e"), 40], vec![sym("ptr+"), sym("rawbuf"), sym("kl")], 12],
                                        vec![sym("if"), vec![sym("or"), vec![sym("=="), sym("suite"), 2], vec![sym("=="), sym("x64p"), 0]], vec![sym("memcpy"), vec![sym("ptr+"), sym("e"), 1600], vec![sym("ptr+"), sym("rawbuf"), vec![sym("+"), sym("kl"), 12]], sym("kl")]],
                                        vec![sym("store-rel"), sym("i64"), sym("e"), 16, 1],
                                        vec![sym("store-rel"), sym("i64"), sym("e"), 0, sym("h")],
                                        vec![sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")],
                                        vec![sym("$x3"), sym("info"), 0, sym("ep"), 8, 1, 16, vec![sym("ptr->i64"), sym("rawbuf")]],
                                        vec![sym("ret"), 1]
                                    ],
                                    vec![
                                        sym("progn"),
                                        vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96],
                                        vec![sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")],
                                        vec![sym("ret"), -1]
                                    ]
                                ]
                            ]
                        ],
                        vec![sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
                    ]
                ],
                vec![sym("$x23"), sym("k"), 1]
            ]
        ]
    ]]]], vec![
        sym("$x9"),
        vec![sym("bp"), vec![sym("call"), "rt_w1d_sslot_borrow", sym("h"), sym("want"), sym("rawbuf")]],
        vec![sym("$x14"), vec![sym("=="), sym("bp"), 0], -1],
        vec![sym("store"), sym("i64"), sym("info"), 16, sym("bp")],
        vec![sym("ret"), 1]
    ]]]]]
}

/// RFC 9001 Section 5 header protection (AES-128/256-ECB & ChaCha20), AEAD slow dispatch, and RFC 9000 App A.3 PN.
// local
fn xa_air_rt_w1d_sslot_quic_ops() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_sslot_quic_decode_pn",
            vec![vec![sym("$x7"), sym("largest"), sym("trunc_pn"), sym("pn_len")]],
            sym("i64"),
            vec![
                sym("$x8"),
                vec![
                    sym("exp_pn"),
                    vec![sym("+"), sym("largest"), 1],
                    sym("pn_win"),
                    vec![sym("shl"), 1, vec![sym("shl"), sym("pn_len"), 3]],
                    sym("pn_hwin"),
                    vec![sym("shr"), sym("pn_win"), 1],
                    sym("pn_mask"),
                    vec![sym("-"), sym("pn_win"), 1],
                    sym("lim"),
                    vec![sym("shl"), 1, 62],
                    sym("cand"),
                    vec![
                        sym("or"),
                        vec![sym("and"), sym("exp_pn"), vec![sym("xor"), sym("pn_mask"), -1]],
                        vec![sym("and"), sym("trunc_pn"), sym("pn_mask")]
                    ]
                ],
                vec![
                    sym("$x14"),
                    vec![
                        sym("and"),
                        vec![sym("<="), sym("cand"), vec![sym("-"), sym("exp_pn"), sym("pn_hwin")]],
                        vec![sym("<"), sym("cand"), vec![sym("-"), sym("lim"), sym("pn_win")]]
                    ],
                    vec![sym("+"), sym("cand"), sym("pn_win")]
                ],
                vec![
                    sym("$x14"),
                    vec![
                        sym("and"),
                        vec![sym(">"), sym("cand"), vec![sym("+"), sym("exp_pn"), sym("pn_hwin")]],
                        vec![sym(">="), sym("cand"), sym("pn_win")]
                    ],
                    vec![sym("-"), sym("cand"), sym("pn_win")]
                ],
                vec![sym("ret"), sym("cand")]
            ]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sslot_quic_hp",
            vec![
                vec![
                    sym("$x7"),
                    sym("suite"),
                    sym("fl"),
                    sym("hpp"),
                    sym("cep"),
                    sym("cmode"),
                    sym("samplep"),
                    sym("maskp")
                ]
            ],
            sym("->"),
            None,
            vec![sym("attrs"), sym("noguard")],
            vec![
                sym("if"),
                vec![sym("or"), vec![sym("=="), sym("suite"), 1], vec![sym("=="), sym("suite"), 2]],
                vec![
                    sym("$x9"),
                    vec![sym("c5"), 0],
                    vec![
                        sym("impl"),
                        vec![sym("x86-64"), vec![sym("set!"), sym("c5"), 1]],
                        vec![sym("aarch64"), vec![sym("set!"), sym("c5"), 1]],
                        vec![sym("portable"), vec![sym("set!"), sym("c5"), 0]]
                    ],
                    vec![
                        sym("if"),
                        vec![
                            sym("and"),
                            vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0],
                            vec![sym("!="), sym("c5"), 0],
                            vec![sym("!="), sym("cep"), 0]
                        ],
                        vec![
                            sym("let"),
                            vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]]],
                            vec![
                                sym("$x3"),
                                sym("ctx"),
                                0,
                                sym("hpp"),
                                8,
                                sym("samplep"),
                                16,
                                sym("maskp"),
                                24,
                                vec![sym("+"), sym("cep"), 1536],
                                32,
                                sym("cmode")
                            ],
                            vec![
                                sym("if"),
                                vec![sym("=="), sym("suite"), 1],
                                vec![sym("call"), "rt_aead_aes128_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]],
                                vec![sym("call"), "rt_aead_aes256_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]]
                            ],
                            vec![sym("ret")]
                        ]
                    ],
                    vec![
                        sym("$x9"),
                        vec![
                            sym("kp_use"),
                            vec![
                                sym("if"),
                                vec![sym("and"), vec![sym("!="), sym("cep"), 0], vec![sym("=="), sym("cmode"), 2]],
                                vec![sym("+"), sym("cep"), 1600],
                                sym("hpp")
                            ]
                        ],
                        vec![
                            sym("$x12"),
                            vec![sym("and"), sym("fl"), 2],
                            vec![
                                sym("let"),
                                vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]]],
                                vec![sym("$x3"), sym("ctx"), 0, sym("kp_use"), 8, sym("samplep"), 16, sym("maskp"), 24, 0, 32, 0],
                                vec![
                                    sym("if"),
                                    vec![sym("=="), sym("suite"), 1],
                                    vec![sym("call"), "rt_aead_aes128_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]],
                                    vec![sym("call"), "rt_aead_aes256_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]]
                                ]
                            ],
                            vec![
                                sym("progn"),
                                vec![
                                    sym("call-void"),
                                    "rt_w1d_aes_ecb_enc_sw_run",
                                    sym("kp_use"),
                                    vec![sym("if"), vec![sym("=="), sym("suite"), 1], 10, 14],
                                    sym("samplep"),
                                    sym("maskp")
                                ],
                                vec![sym("call-void"), "rt_w1d_aes_scrub_stack"]
                            ]
                        ]
                    ],
                    vec![sym("ret")]
                ]
            ],
            vec![
                sym("let*"),
                vec![
                    vec![
                        sym("ctr"),
                        sym("i64"),
                        vec![
                            sym("zext"),
                            sym("i64"),
                            vec![sym("load"), sym("i32"), vec![sym("i64->ptr"), sym("samplep")], 0]
                        ]
                    ],
                    vec![sym("blk"), sym("ptr"), vec![sym("alloca"), 64]]
                ],
                vec![
                    sym("call-void"),
                    "rt_w1d_chacha20_block_hw",
                    sym("hpp"),
                    vec![sym("+"), sym("samplep"), 4],
                    sym("ctr"),
                    vec![sym("ptr->i64"), sym("blk")],
                    sym("fl")
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    vec![sym("i64->ptr"), sym("maskp")],
                    0,
                    vec![sym("load"), sym("i64"), sym("blk"), 0]
                ],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("blk"), 64]
            ]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sslot_quic_aead",
            vec![
                vec![
                    sym("$x7"),
                    sym("suite"),
                    sym("fl"),
                    sym("kp"),
                    sym("cep"),
                    sym("cmode"),
                    sym("np"),
                    sym("ap"),
                    sym("alen"),
                    sym("ip"),
                    sym("plen"),
                    sym("op"),
                    sym("tagp"),
                    sym("isdec")
                ]
            ],
            sym("i64"),
            vec![
                sym("if"),
                vec![sym("or"), vec![sym("=="), sym("suite"), 1], vec![sym("=="), sym("suite"), 2]],
                vec![
                    sym("let"),
                    vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 112]]],
                    vec![
                        sym("$x3"),
                        sym("ctx"),
                        0,
                        sym("kp"),
                        8,
                        sym("np"),
                        16,
                        sym("ap"),
                        24,
                        sym("alen"),
                        32,
                        sym("ip"),
                        40,
                        sym("plen"),
                        48,
                        sym("op"),
                        56,
                        sym("tagp"),
                        64,
                        sym("isdec"),
                        72,
                        sym("fl"),
                        80,
                        12,
                        88,
                        sym("cep"),
                        96,
                        sym("cmode"),
                        104,
                        0
                    ],
                    vec![
                        sym("$x12"),
                        vec![sym("and"), sym("fl"), 2],
                        vec![
                            sym("if"),
                            vec![sym("=="), sym("suite"), 1],
                            vec![sym("ret"), vec![sym("call"), "rt_aead_aes128_gcm_hw", vec![sym("ptr->i64"), sym("ctx")]]],
                            vec![sym("ret"), vec![sym("call"), "rt_aead_aes256_gcm_hw", vec![sym("ptr->i64"), sym("ctx")]]]
                        ],
                        vec![
                            sym("ret"),
                            vec![
                                sym("call"),
                                "rt_w1d_aes_gcm_sw",
                                sym("ctx"),
                                vec![sym("if"), vec![sym("=="), sym("suite"), 1], 10, 14]
                            ]
                        ]
                    ]
                ]
            ],
            vec![
                sym("$x12"),
                vec![sym("and"), sym("fl"), 68],
                vec![
                    sym("let"),
                    vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 88]]],
                    vec![
                        sym("call-void"),
                        "rt_w1d_cc_ctx_init",
                        sym("ctx"),
                        sym("kp"),
                        sym("np"),
                        sym("ap"),
                        sym("alen")
                    ],
                    vec![
                        sym("ret"),
                        vec![sym("call"), "rt_w1d_cc_aead_hw", sym("ctx"), sym("ip"), sym("plen"), sym("op"), sym("isdec")]
                    ]
                ]
            ],
            vec![
                sym("let"),
                vec![vec![sym("otk"), sym("ptr"), vec![sym("alloca"), 64]], vec![sym("ok"), sym("i64"), 0]],
                vec![sym("call-void"), "rt_w1d_chacha20_block_sw", sym("kp"), sym("np"), 0, sym("otk")],
                vec![
                    sym("$x13"),
                    sym("isdec"),
                    vec![
                        sym("progn"),
                        vec![
                            sym("if"),
                            vec![sym(">"), sym("plen"), 0],
                            vec![
                                sym("call-void"),
                                "rt_w1d_chacha20_xor_sw",
                                sym("kp"),
                                sym("np"),
                                1,
                                sym("ip"),
                                sym("plen"),
                                sym("op")
                            ]
                        ],
                        vec![
                            sym("call-void"),
                            "rt_w1d_poly1305_aead",
                            sym("otk"),
                            sym("ap"),
                            sym("alen"),
                            sym("op"),
                            sym("plen"),
                            sym("tagp")
                        ],
                        vec![sym("set!"), sym("ok"), 1]
                    ],
                    vec![
                        sym("let"),
                        vec![vec![sym("tag"), sym("ptr"), vec![sym("alloca"), 16]]],
                        vec![
                            sym("call-void"),
                            "rt_w1d_poly1305_aead",
                            sym("otk"),
                            sym("ap"),
                            sym("alen"),
                            sym("ip"),
                            sym("plen"),
                            vec![sym("ptr->i64"), sym("tag")]
                        ],
                        vec![
                            sym("$x11"),
                            vec![
                                sym("=="),
                                vec![sym("call"), "rt_w1d_aead_tag_eq", vec![sym("ptr->i64"), sym("tag")], sym("tagp")],
                                1
                            ],
                            vec![
                                sym("if"),
                                vec![sym(">"), sym("plen"), 0],
                                vec![
                                    sym("call-void"),
                                    "rt_w1d_chacha20_xor_sw",
                                    sym("kp"),
                                    sym("np"),
                                    1,
                                    sym("ip"),
                                    sym("plen"),
                                    sym("op")
                                ]
                            ],
                            vec![sym("set!"), sym("ok"), 1]
                        ],
                        vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("tag"), 16]
                    ]
                ],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("otk"), 64],
                vec![sym("ret"), sym("ok")]
            ]
        ]
    ]
}

/// Raw-pointer QUIC v1 packet seal executor (`rt_w1d_sslot_quic_seal_exec`).
// local
fn xa_air_rt_w1d_sslot_quic_seal_exec() -> Val {
    vec![vec![sym("routine"), "rt_w1d_sslot_quic_seal_exec", vec![
        vec![
            sym("$x7"),
            sym("suite"),
            sym("h"),
            sym("pn"),
            sym("pn_off"),
            sym("pn_len"),
            sym("ip"),
            sym("pt_len"),
            sym("op")
        ]
    ], sym("->"), vec![sym("i64")], vec![sym("attrs"), sym("noguard"), sym("noinline")], vec![sym("let*"), vec![
        vec![sym("fl"), sym("i64"), vec![sym("call"), "rt_w1d_aead_hw_flags"]],
        vec![sym("rawbuf"), sym("ptr"), vec![sym("alloca"), 96]],
        vec![sym("info"), sym("ptr"), vec![sym("alloca"), 24]],
        vec![
            sym("acq"),
            sym("i64"),
            vec![
                sym("call"),
                "rt_w1d_sslot_quic_acquire",
                sym("h"),
                sym("suite"),
                sym("fl"),
                sym("rawbuf"),
                sym("info")
            ]
        ]
    ], vec![sym("$x14"), vec![sym("<"), sym("acq"), 0], -1], vec![
        sym("let*"),
        vec![
            vec![
                sym("$x2"),
                sym("cep"),
                vec![sym("load"), sym("i64"), sym("info"), 0],
                sym("cmode"),
                vec![sym("load"), sym("i64"), sym("info"), 8],
                sym("basep"),
                vec![sym("load"), sym("i64"), sym("info"), 16],
                sym("kl"),
                vec![sym("if"), vec![sym("=="), sym("suite"), 1], 16, 32],
                sym("kp"),
                vec![sym("if"), vec![sym("=="), sym("cmode"), 2], 0, sym("basep")],
                sym("ivp"),
                vec![
                    sym("if"),
                    vec![sym("=="), sym("cmode"), 2],
                    vec![sym("+"), sym("cep"), 40],
                    vec![sym("+"), sym("basep"), sym("kl")]
                ],
                sym("hpp"),
                vec![
                    sym("if"),
                    vec![sym("=="), sym("cmode"), 2],
                    vec![sym("+"), sym("cep"), 1600],
                    vec![sym("+"), sym("basep"), vec![sym("+"), sym("kl"), 12]]
                ],
                sym("hdr_len"),
                vec![sym("+"), sym("pn_off"), sym("pn_len")]
            ],
            vec![sym("optr"), sym("ptr"), vec![sym("i64->ptr"), sym("op")]],
            vec![sym("iv"), sym("ptr"), vec![sym("i64->ptr"), sym("ivp")]],
            vec![
                sym("b0"),
                sym("i64"),
                vec![
                    sym("or"),
                    vec![sym("and"), vec![sym("$x5"), sym("optr"), 0], 252],
                    vec![sym("-"), sym("pn_len"), 1]
                ]
            ],
            vec![sym("nonce"), sym("ptr"), vec![sym("alloca"), 16]],
            vec![sym("mask"), sym("ptr"), vec![sym("alloca"), 16]],
            vec![sym("$x2"), sym("ok"), 0, sym("mc"), 0]
        ],
        vec![sym("$x4"), sym("optr"), 0, sym("b0")],
        vec![
            sym("if"),
            vec![sym("=="), sym("pn_len"), 4],
            vec![
                sym("store"),
                sym("i32"),
                vec![sym("i64->ptr"), vec![sym("+"), sym("op"), sym("pn_off")]],
                0,
                vec![sym("bswap32"), vec![sym("trunc"), sym("i32"), sym("pn")]]
            ],
            vec![
                sym("$x9"),
                vec![sym("j"), 0],
                vec![
                    sym("while"),
                    vec![sym("<"), sym("j"), sym("pn_len")],
                    vec![
                        sym("$x4"),
                        vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("+"), sym("pn_off"), sym("j")]]],
                        0,
                        vec![
                            sym("and"),
                            vec![
                                sym("shr"),
                                sym("pn"),
                                vec![sym("shl"), vec![sym("-"), vec![sym("-"), sym("pn_len"), 1], sym("j")], 3]
                            ],
                            255
                        ]
                    ],
                    vec![sym("$x23"), sym("j"), 1]
                ]
            ]
        ],
        vec![sym("store"), sym("i32"), sym("nonce"), 0, vec![sym("load"), sym("i32"), sym("iv"), 0]],
        vec![
            sym("store"),
            sym("i32"),
            sym("nonce"),
            4,
            vec![
                sym("trunc"),
                sym("i32"),
                vec![
                    sym("xor"),
                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("iv"), 4]],
                    vec![
                        sym("zext"),
                        sym("i64"),
                        vec![sym("bswap32"), vec![sym("trunc"), sym("i32"), vec![sym("shr"), sym("pn"), 32]]]
                    ]
                ]
            ]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("nonce"),
            8,
            vec![
                sym("trunc"),
                sym("i32"),
                vec![
                    sym("xor"),
                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("iv"), 8]],
                    vec![sym("zext"), sym("i64"), vec![sym("bswap32"), vec![sym("trunc"), sym("i32"), sym("pn")]]]
                ]
            ]
        ],
        vec![
            sym("if"),
            vec![
                sym("and"),
                vec![sym("or"), vec![sym("=="), sym("suite"), 1], vec![sym("=="), sym("suite"), 2]],
                vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0]
            ],
            vec![
                sym("let"),
                vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 112]]],
                vec![
                    sym("$x3"),
                    sym("ctx"),
                    0,
                    sym("kp"),
                    8,
                    vec![sym("ptr->i64"), sym("nonce")],
                    16,
                    sym("op"),
                    24,
                    sym("hdr_len"),
                    32,
                    sym("ip"),
                    40,
                    sym("pt_len"),
                    48,
                    vec![sym("+"), sym("op"), sym("hdr_len")],
                    56,
                    vec![sym("+"), sym("op"), vec![sym("+"), sym("hdr_len"), sym("pt_len")]],
                    64,
                    0,
                    72,
                    sym("fl"),
                    80,
                    12,
                    88,
                    sym("cep"),
                    96,
                    sym("cmode"),
                    104,
                    0
                ],
                vec![
                    sym("set!"),
                    sym("ok"),
                    vec![sym("call"), "rt_w1d_aes_gcm_hw_cached", sym("ctx"), sym("suite"), sym("cmode"), sym("pt_len")]
                ]
            ],
            vec![
                sym("set!"),
                sym("ok"),
                vec![
                    sym("call"),
                    "rt_w1d_sslot_quic_aead",
                    sym("suite"),
                    sym("fl"),
                    sym("kp"),
                    sym("cep"),
                    sym("cmode"),
                    vec![sym("ptr->i64"), sym("nonce")],
                    sym("op"),
                    sym("hdr_len"),
                    sym("ip"),
                    sym("pt_len"),
                    vec![sym("+"), sym("op"), sym("hdr_len")],
                    vec![sym("+"), sym("op"), vec![sym("+"), sym("hdr_len"), sym("pt_len")]],
                    0
                ]
            ]
        ],
        vec![
            sym("if"),
            vec![sym("=="), sym("ok"), 1],
            vec![
                sym("$x9"),
                vec![
                    sym("b0_mask"),
                    vec![sym("-"), 31, vec![sym("and"), vec![sym("shr"), sym("b0"), 3], 16]],
                    sym("c5"),
                    0
                ],
                vec![
                    sym("impl"),
                    vec![sym("x86-64"), vec![sym("set!"), sym("c5"), 1]],
                    vec![sym("aarch64"), vec![sym("set!"), sym("c5"), 1]],
                    vec![sym("portable"), vec![sym("set!"), sym("c5"), 0]]
                ],
                vec![
                    sym("if"),
                    vec![
                        sym("and"),
                        vec![sym("or"), vec![sym("=="), sym("suite"), 1], vec![sym("=="), sym("suite"), 2]],
                        vec![
                            sym("and"),
                            vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0],
                            vec![sym("and"), vec![sym("!="), sym("c5"), 0], vec![sym("!="), sym("cep"), 0]]
                        ]
                    ],
                    vec![
                        sym("let"),
                        vec![vec![sym("ectx"), sym("ptr"), vec![sym("alloca"), 40]]],
                        vec![
                            sym("$x3"),
                            sym("ectx"),
                            0,
                            sym("hpp"),
                            8,
                            vec![sym("+"), sym("op"), vec![sym("+"), sym("pn_off"), 4]],
                            16,
                            vec![sym("ptr->i64"), sym("mask")],
                            24,
                            vec![sym("+"), sym("cep"), 1536],
                            32,
                            sym("cmode")
                        ],
                        vec![
                            sym("if"),
                            vec![sym("=="), sym("suite"), 1],
                            vec![sym("call"), "rt_aead_aes128_ecb_hw", vec![sym("ptr->i64"), sym("ectx")]],
                            vec![sym("call"), "rt_aead_aes256_ecb_hw", vec![sym("ptr->i64"), sym("ectx")]]
                        ]
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sslot_quic_hp",
                        sym("suite"),
                        sym("fl"),
                        sym("hpp"),
                        sym("cep"),
                        sym("cmode"),
                        vec![sym("+"), sym("op"), vec![sym("+"), sym("pn_off"), 4]],
                        vec![sym("ptr->i64"), sym("mask")]
                    ]
                ],
                vec![
                    sym("$x4"),
                    sym("optr"),
                    0,
                    vec![sym("xor"), sym("b0"), vec![sym("and"), vec![sym("$x5"), sym("mask"), 0], sym("b0_mask")]]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), sym("pn_len"), 4],
                    vec![
                        sym("let"),
                        vec![vec![sym("pptr"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("+"), sym("op"), sym("pn_off")]]]],
                        vec![
                            sym("store"),
                            sym("i32"),
                            sym("pptr"),
                            0,
                            vec![
                                sym("trunc"),
                                sym("i32"),
                                vec![
                                    sym("xor"),
                                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("pptr"), 0]],
                                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("mask"), 1]]
                                ]
                            ]
                        ]
                    ],
                    vec![
                        sym("$x9"),
                        vec![sym("j"), 0],
                        vec![
                            sym("while"),
                            vec![sym("<"), sym("j"), sym("pn_len")],
                            vec![
                                sym("let*"),
                                vec![
                                    vec![
                                        sym("pptr"),
                                        sym("ptr"),
                                        vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("+"), sym("pn_off"), sym("j")]]]
                                    ],
                                    vec![sym("cur"), sym("i64"), vec![sym("$x5"), sym("pptr"), 0]]
                                ],
                                vec![
                                    sym("$x4"),
                                    sym("pptr"),
                                    0,
                                    vec![sym("xor"), sym("cur"), vec![sym("$x5"), sym("mask"), vec![sym("+"), 1, sym("j")]]]
                                ]
                            ],
                            vec![sym("$x23"), sym("j"), 1]
                        ]
                    ]
                ]
            ]
        ],
        vec![
            sym("impl"),
            vec![sym("wasm32"), vec![sym("progn")]],
            vec![
                sym("portable"),
                vec![sym("set!"), sym("mc"), vec![sym("$x6"), vec![sym("sym-addr"), "rt_multicore_active"], 0]]
            ]
        ],
        vec![
            sym("if"),
            vec![
                sym("and"),
                vec![sym("!="), sym("cep"), 0],
                vec![sym("or"), vec![sym("!="), sym("cmode"), 2], vec![sym("!="), sym("mc"), 0]]
            ],
            vec![
                sym("if"),
                vec![sym("and"), vec![sym("=="), sym("cmode"), 1], vec![sym("!="), sym("ok"), 1]],
                vec![sym("call-void"), "rt_w1d_sslot_gcm_abort", sym("cep")],
                vec![sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
            ]
        ],
        vec![
            sym("if"),
            vec![sym("=="), sym("basep"), vec![sym("ptr->i64"), sym("rawbuf")]],
            vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96]
        ],
        vec![sym("store-rel"), sym("i64"), sym("nonce"), 0, 0],
        vec![sym("store-rel"), sym("i64"), sym("nonce"), 8, 0],
        vec![sym("store-rel"), sym("i64"), sym("mask"), 0, 0],
        vec![sym("store-rel"), sym("i64"), sym("mask"), 8, 0],
        vec![sym("ret"), sym("ok")]
    ]]]]
}

/// Zero-allocation QUIC v1 packet seal builtin entrypoints (`secret-slot-quic-1rtt-seal-into`).
// local
fn xa_air_rt_w1d_sslot_quic_seal_into() -> Val {
    vec![vec![sym("routine"), "rt_w1d_sslot_quic_seal_into", vec![
        vec![sym("affine"), sym("i64")],
        vec![sym("pkt"), sym("val")],
        vec![sym("suitev"), sym("val")],
        vec![sym("hv"), sym("val")],
        vec![sym("pnv"), sym("val")],
        vec![sym("pnoffv"), sym("val")],
        vec![sym("pnlenv"), sym("val")],
        vec![sym("pt"), sym("val")],
        vec![sym("ptlenv"), sym("val")]
    ], sym("->"), vec![sym("val")], vec![sym("$x9"), vec![
        sym("dw"),
        vec![sym("val->i64"), sym("pkt")],
        sym("sw"),
        vec![sym("val->i64"), sym("pt")],
        sym("ws"),
        vec![sym("val->i64"), sym("suitev")],
        sym("wh"),
        vec![sym("val->i64"), sym("hv")],
        sym("wo"),
        vec![sym("val->i64"), sym("pnoffv")],
        sym("wl"),
        vec![sym("val->i64"), sym("pnlenv")],
        sym("wpl"),
        vec![sym("val->i64"), sym("ptlenv")]
    ], vec![
        sym("$x16"),
        vec![sym("!="), vec![sym("and"), sym("dw"), 7], 5],
        "rt_w1d_err_not_u8v_val",
        sym("dw")
    ], vec![
        sym("$x16"),
        vec![sym("!="), vec![sym("and"), vec![sym("$x6"), sym("dw"), -5], 248], 248],
        "rt_w1d_err_not_u8v_val",
        sym("dw")
    ], vec![
        sym("$x16"),
        vec![sym("!="), vec![sym("and"), sym("sw"), 7], 5],
        "rt_w1d_err_not_u8v_val",
        sym("sw")
    ], vec![
        sym("$x16"),
        vec![sym("!="), vec![sym("and"), vec![sym("$x6"), sym("sw"), -5], 248], 248],
        "rt_w1d_err_not_u8v_val",
        sym("sw")
    ], vec![
        sym("$x11"),
        vec![
            sym("!="),
            vec![
                sym("and"),
                vec![
                    sym("or"),
                    vec![sym("or"), sym("ws"), sym("wh")],
                    vec![sym("or"), vec![sym("or"), sym("wo"), sym("wl")], sym("wpl")]
                ],
                7
            ],
            0
        ],
        vec![sym("call-void"), "rt_err_not_num"],
        vec![sym("ret"), vec![None]]
    ], vec![
        sym("$x8"),
        vec![
            sym("pn"),
            vec![sym("call"), "rt_w1d_val_to_i64", sym("pnv")],
            sym("suite"),
            vec![sym("sar"), sym("ws"), 3],
            sym("h"),
            vec![sym("sar"), sym("wh"), 3],
            sym("pn_off"),
            vec![sym("sar"), sym("wo"), 3],
            sym("pn_len"),
            vec![sym("sar"), sym("wl"), 3],
            sym("pt_len"),
            vec![sym("sar"), sym("wpl"), 3],
            sym("dlen"),
            vec![sym("$x6"), sym("dw"), 3],
            sym("srclen"),
            vec![sym("$x6"), sym("sw"), 3],
            sym("same"),
            vec![sym("if"), vec![sym("=="), sym("dw"), sym("sw")], 1, 0],
            sym("u32lim"),
            vec![sym("shl"), 1, 32]
        ],
        vec![
            sym("$x11"),
            vec![
                sym("or"),
                vec![sym("<"), sym("suite"), 1],
                vec![sym(">"), sym("suite"), 3],
                vec![sym("<"), sym("pn"), 0],
                vec![sym(">="), sym("pn"), vec![sym("shl"), 1, 62]]
            ],
            vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
            vec![sym("ret"), vec![None]]
        ],
        vec![
            sym("$x16"),
            vec![
                sym("or"),
                vec![sym("<"), sym("pn_off"), 1],
                vec![sym("<"), sym("pn_len"), 1],
                vec![sym(">"), sym("pn_len"), 4],
                vec![sym("<"), sym("pt_len"), 0],
                vec![sym("<"), vec![sym("+"), sym("pn_len"), sym("pt_len")], 4]
            ],
            "rt_prim_oob_val"
        ],
        vec![
            sym("if"),
            vec![
                sym("or"),
                vec![sym(">="), sym("pt_len"), sym("u32lim")],
                vec![sym(">"), sym("pn_off"), vec![sym("-"), sym("dlen"), sym("pn_len")]]
            ],
            vec![
                sym("if"),
                vec![sym(">="), sym("pt_len"), sym("u32lim")],
                vec![
                    sym("progn"),
                    vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aead_too_long"]],
                    vec![sym("ret"), vec![None]]
                ],
                vec![sym("tailcall"), "rt_prim_oob_val"]
            ]
        ],
        vec![
            sym("$x9"),
            vec![sym("hdr_len"), vec![sym("+"), sym("pn_off"), sym("pn_len")]],
            vec![
                sym("$x11"),
                vec![sym(">="), sym("hdr_len"), sym("u32lim")],
                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aead_too_long"]],
                vec![sym("ret"), vec![None]]
            ],
            vec![
                sym("$x16"),
                vec![
                    sym("or"),
                    vec![sym("<"), vec![sym("-"), sym("dlen"), sym("hdr_len")], 16],
                    vec![sym(">"), sym("pt_len"), vec![sym("-"), vec![sym("-"), sym("dlen"), sym("hdr_len")], 16]]
                ],
                "rt_prim_oob_val"
            ],
            vec![
                sym("$x13"),
                sym("same"),
                vec![sym("$x16"), vec![sym(">"), sym("pt_len"), sym("srclen")], "rt_prim_oob_val"],
                vec![
                    sym("$x16"),
                    vec![sym(">"), sym("pt_len"), vec![sym("-"), sym("srclen"), sym("hdr_len")]],
                    "rt_prim_oob_val"
                ]
            ],
            vec![
                sym("$x9"),
                vec![
                    sym("sb"),
                    vec![sym("tc-load"), sym("sandbox")],
                    sym("reuse"),
                    0,
                    sym("obj"),
                    0,
                    sym("dobj"),
                    vec![sym("-"), vec![sym("val->i64"), sym("pkt")], 5]
                ],
                vec![
                    sym("$x15"),
                    vec![
                        sym("and"),
                        vec![sym("!="), sym("affine"), 0],
                        vec![sym("!="), sym("sb"), 2],
                        vec![
                            sym("or"),
                            vec![
                                sym("and"),
                                vec![sym("=="), vec![sym("tc-load"), sym("arena-base")], 0],
                                vec![
                                    sym("and"),
                                    vec![sym("u>="), sym("dobj"), vec![sym("tc-load"), sym("nursery-start")]],
                                    vec![sym("u<"), sym("dobj"), vec![sym("tc-load"), sym("nursery-end")]]
                                ]
                            ],
                            vec![sym("=="), vec![sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1]
                        ]
                    ],
                    sym("reuse"),
                    1
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), sym("sb"), 2],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        vec![
                            sym("+"),
                            vec![sym("+"), 2, vec![sym("shr"), vec![sym("+"), sym("hdr_len"), sym("pt_len")], 4]],
                            vec![
                                sym("$x13"),
                                sym("reuse"),
                                vec![sym("shr"), vec![sym("and"), vec![sym("+"), sym("dlen"), 23], -8], 6],
                                0
                            ]
                        ]
                    ]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), sym("reuse"), 1],
                    vec![sym("set!"), sym("obj"), vec![sym("-"), vec![sym("val->i64"), sym("pkt")], 5]],
                    vec![
                        sym("$x9"),
                        vec![sym("total"), vec![sym("and"), vec![sym("+"), sym("dlen"), 23], -8]],
                        vec![sym("set!"), sym("obj"), vec![sym("call"), "rt_alloc", sym("total")]],
                        vec![
                            sym("$x9"),
                            vec![sym("dsrc"), vec![sym("-"), vec![sym("val->i64"), sym("pkt")], 5]],
                            vec![
                                sym("memcpy"),
                                vec![sym("i64->ptr"), vec![sym("+"), sym("obj"), 8]],
                                vec![sym("i64->ptr"), vec![sym("+"), sym("dsrc"), 8]],
                                vec![sym("-"), sym("total"), 8]
                            ],
                            vec![
                                sym("store"),
                                sym("i64"),
                                vec![sym("i64->ptr"), sym("obj")],
                                0,
                                vec![sym("and"), vec![sym("$x6"), sym("dsrc"), 0], -5]
                            ]
                        ]
                    ]
                ],
                vec![
                    sym("let*"),
                    vec![
                        vec![sym("res"), sym("val"), vec![sym("i64->val"), vec![sym("or"), sym("obj"), 5]]],
                        vec![
                            sym("$x2"),
                            sym("ip"),
                            vec![
                                sym("+"),
                                vec![sym("+"), vec![sym("val->i64"), sym("pt")], 11],
                                vec![sym("if"), vec![sym("=="), sym("same"), 1], sym("hdr_len"), 0]
                            ],
                            sym("op"),
                            vec![sym("+"), vec![sym("val->i64"), sym("res")], 11],
                            sym("rc"),
                            vec![
                                sym("call"),
                                "rt_w1d_sslot_quic_seal_exec",
                                sym("suite"),
                                sym("h"),
                                sym("pn"),
                                sym("pn_off"),
                                sym("pn_len"),
                                sym("ip"),
                                sym("pt_len"),
                                sym("op")
                            ]
                        ]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("!="), sym("rc"), 1],
                        vec![
                            sym("$x13"),
                            sym("rc"),
                            vec![
                                sym("call-void"),
                                "rt_w1d_sslot_zero_bytes",
                                vec![sym("i64->ptr"), sym("op")],
                                vec![sym("+"), sym("hdr_len"), vec![sym("+"), sym("pt_len"), 16]]
                            ]
                        ],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![sym("ret"), sym("res")]
                ]
            ]
        ]
    ]]], vec![
        sym("routine"),
        "rt_b_secret_slot_quic_1rtt_seal_into",
        vec![
            vec![sym("pkt"), sym("val")],
            vec![sym("suite"), sym("val")],
            vec![sym("h"), sym("val")],
            vec![sym("pn"), sym("val")],
            vec![sym("pnoff"), sym("val")],
            vec![sym("pnlen"), sym("val")],
            vec![sym("pt"), sym("val")],
            vec![sym("ptlen"), sym("val")]
        ],
        sym("val"),
        vec![
            sym("tailcall"),
            "rt_w1d_sslot_quic_seal_into",
            0,
            sym("pkt"),
            sym("suite"),
            sym("h"),
            sym("pn"),
            sym("pnoff"),
            sym("pnlen"),
            sym("pt"),
            sym("ptlen")
        ]
    ], vec![
        sym("routine"),
        "rt_fbip_secret_slot_quic_1rtt_seal_into",
        vec![
            vec![sym("pkt"), sym("val")],
            vec![sym("suite"), sym("val")],
            vec![sym("h"), sym("val")],
            vec![sym("pn"), sym("val")],
            vec![sym("pnoff"), sym("val")],
            vec![sym("pnlen"), sym("val")],
            vec![sym("pt"), sym("val")],
            vec![sym("ptlen"), sym("val")]
        ],
        sym("val"),
        vec![
            sym("tailcall"),
            "rt_w1d_sslot_quic_seal_into",
            1,
            sym("pkt"),
            sym("suite"),
            sym("h"),
            sym("pn"),
            sym("pnoff"),
            sym("pnlen"),
            sym("pt"),
            sym("ptlen")
        ]
    ]]
}

/// Raw-pointer QUIC v1 packet open executor (`rt_w1d_sslot_quic_open_exec`).
// local
fn xa_air_rt_w1d_sslot_quic_open_exec() -> Val {
    vec![vec![sym("routine"), "rt_w1d_sslot_quic_open_exec", vec![
        vec![
            sym("$x7"),
            sym("suite"),
            sym("h"),
            sym("largest"),
            sym("pn_off"),
            sym("sp"),
            sym("op"),
            sym("pkt_len")
        ]
    ], sym("->"), vec![sym("i64")], vec![sym("attrs"), sym("noguard"), sym("noinline")], vec![sym("let*"), vec![
        vec![sym("fl"), sym("i64"), vec![sym("call"), "rt_w1d_aead_hw_flags"]],
        vec![sym("rawbuf"), sym("ptr"), vec![sym("alloca"), 96]],
        vec![sym("info"), sym("ptr"), vec![sym("alloca"), 24]],
        vec![
            sym("acq"),
            sym("i64"),
            vec![
                sym("call"),
                "rt_w1d_sslot_quic_acquire",
                sym("h"),
                sym("suite"),
                sym("fl"),
                sym("rawbuf"),
                sym("info")
            ]
        ]
    ], vec![sym("$x14"), vec![sym("<"), sym("acq"), 0], -1], vec![sym("let*"), vec![
        vec![
            sym("$x2"),
            sym("cep"),
            vec![sym("load"), sym("i64"), sym("info"), 0],
            sym("cmode"),
            vec![sym("load"), sym("i64"), sym("info"), 8],
            sym("basep"),
            vec![sym("load"), sym("i64"), sym("info"), 16],
            sym("kl"),
            vec![sym("if"), vec![sym("=="), sym("suite"), 1], 16, 32],
            sym("kp"),
            vec![sym("if"), vec![sym("=="), sym("cmode"), 2], 0, sym("basep")],
            sym("ivp"),
            vec![
                sym("if"),
                vec![sym("=="), sym("cmode"), 2],
                vec![sym("+"), sym("cep"), 40],
                vec![sym("+"), sym("basep"), sym("kl")]
            ],
            sym("hpp"),
            vec![
                sym("if"),
                vec![sym("=="), sym("cmode"), 2],
                vec![sym("+"), sym("cep"), 1600],
                vec![sym("+"), sym("basep"), vec![sym("+"), sym("kl"), 12]]
            ]
        ],
        vec![sym("nonce"), sym("ptr"), vec![sym("alloca"), 16]],
        vec![sym("mask"), sym("ptr"), vec![sym("alloca"), 16]],
        vec![sym("sptr"), sym("ptr"), vec![sym("i64->ptr"), sym("sp")]],
        vec![sym("optr"), sym("ptr"), vec![sym("i64->ptr"), sym("op")]],
        vec![sym("iv"), sym("ptr"), vec![sym("i64->ptr"), sym("ivp")]],
        vec![sym("c5"), sym("i64"), 0]
    ], vec![
        sym("impl"),
        vec![sym("x86-64"), vec![sym("set!"), sym("c5"), 1]],
        vec![sym("aarch64"), vec![sym("set!"), sym("c5"), 1]],
        vec![sym("portable"), vec![sym("set!"), sym("c5"), 0]]
    ], vec![
        sym("if"),
        vec![
            sym("and"),
            vec![sym("or"), vec![sym("=="), sym("suite"), 1], vec![sym("=="), sym("suite"), 2]],
            vec![
                sym("and"),
                vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0],
                vec![sym("and"), vec![sym("!="), sym("c5"), 0], vec![sym("!="), sym("cep"), 0]]
            ]
        ],
        vec![
            sym("let"),
            vec![vec![sym("ectx"), sym("ptr"), vec![sym("alloca"), 40]]],
            vec![
                sym("$x3"),
                sym("ectx"),
                0,
                sym("hpp"),
                8,
                vec![sym("+"), sym("sp"), vec![sym("+"), sym("pn_off"), 4]],
                16,
                vec![sym("ptr->i64"), sym("mask")],
                24,
                vec![sym("+"), sym("cep"), 1536],
                32,
                sym("cmode")
            ],
            vec![
                sym("if"),
                vec![sym("=="), sym("suite"), 1],
                vec![sym("call"), "rt_aead_aes128_ecb_hw", vec![sym("ptr->i64"), sym("ectx")]],
                vec![sym("call"), "rt_aead_aes256_ecb_hw", vec![sym("ptr->i64"), sym("ectx")]]
            ]
        ],
        vec![
            sym("call-void"),
            "rt_w1d_sslot_quic_hp",
            sym("suite"),
            sym("fl"),
            sym("hpp"),
            sym("cep"),
            sym("cmode"),
            vec![sym("+"), sym("sp"), vec![sym("+"), sym("pn_off"), 4]],
            vec![sym("ptr->i64"), sym("mask")]
        ]
    ], vec![
        sym("$x8"),
        vec![
            sym("prot_b0"),
            vec![sym("$x5"), sym("sptr"), 0],
            sym("b0_mask"),
            vec![sym("-"), 31, vec![sym("and"), vec![sym("shr"), sym("prot_b0"), 3], 16]],
            sym("b0"),
            vec![sym("xor"), sym("prot_b0"), vec![sym("and"), vec![sym("$x5"), sym("mask"), 0], sym("b0_mask")]],
            sym("pn_len"),
            vec![sym("+"), vec![sym("and"), sym("b0"), 3], 1],
            sym("hdr_len"),
            vec![sym("+"), sym("pn_off"), sym("pn_len")],
            sym("pt_len"),
            vec![sym("-"), vec![sym("-"), sym("pkt_len"), sym("hdr_len")], 16],
            sym("trunc_pn"),
            0
        ],
        vec![
            sym("if"),
            vec![sym("and"), vec![sym("!="), sym("op"), sym("sp")], vec![sym(">"), sym("pn_off"), 1]],
            vec![
                sym("memcpy"),
                vec![sym("i64->ptr"), vec![sym("+"), sym("op"), 1]],
                vec![sym("i64->ptr"), vec![sym("+"), sym("sp"), 1]],
                vec![sym("-"), sym("pn_off"), 1]
            ]
        ],
        vec![sym("$x4"), sym("optr"), 0, sym("b0")],
        vec![
            sym("if"),
            vec![sym("=="), sym("pn_len"), 4],
            vec![
                sym("let"),
                vec![
                    vec![
                        sym("pnb32"),
                        sym("i32"),
                        vec![
                            sym("trunc"),
                            sym("i32"),
                            vec![
                                sym("xor"),
                                vec![
                                    sym("zext"),
                                    sym("i64"),
                                    vec![sym("load"), sym("i32"), vec![sym("i64->ptr"), vec![sym("+"), sym("sp"), sym("pn_off")]], 0]
                                ],
                                vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("mask"), 1]]
                            ]
                        ]
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    vec![sym("i64->ptr"), vec![sym("+"), sym("op"), sym("pn_off")]],
                    0,
                    sym("pnb32")
                ],
                vec![
                    sym("set!"),
                    sym("trunc_pn"),
                    vec![sym("zext"), sym("i64"), vec![sym("bswap32"), sym("pnb32")]]
                ]
            ],
            vec![
                sym("$x9"),
                vec![sym("j"), 0],
                vec![
                    sym("while"),
                    vec![sym("<"), sym("j"), sym("pn_len")],
                    vec![
                        sym("$x9"),
                        vec![
                            sym("pnb"),
                            vec![
                                sym("xor"),
                                vec![
                                    sym("$x5"),
                                    vec![sym("i64->ptr"), vec![sym("+"), sym("sp"), vec![sym("+"), sym("pn_off"), sym("j")]]],
                                    0
                                ],
                                vec![sym("$x5"), sym("mask"), vec![sym("+"), 1, sym("j")]]
                            ]
                        ],
                        vec![
                            sym("set!"),
                            sym("trunc_pn"),
                            vec![sym("or"), vec![sym("shl"), sym("trunc_pn"), 8], sym("pnb")]
                        ],
                        vec![
                            sym("$x4"),
                            vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("+"), sym("pn_off"), sym("j")]]],
                            0,
                            sym("pnb")
                        ]
                    ],
                    vec![sym("$x23"), sym("j"), 1]
                ]
            ]
        ],
        vec![
            sym("$x8"),
            vec![
                sym("full_pn"),
                vec![sym("call"), "rt_w1d_sslot_quic_decode_pn", sym("largest"), sym("trunc_pn"), sym("pn_len")],
                sym("ok"),
                0,
                sym("aead_ran"),
                0,
                sym("mc"),
                0
            ],
            vec![
                sym("$x11"),
                vec![
                    sym("and"),
                    vec![sym(">="), sym("full_pn"), 0],
                    vec![sym("<"), sym("full_pn"), vec![sym("shl"), 1, 62]]
                ],
                vec![sym("store"), sym("i32"), sym("nonce"), 0, vec![sym("load"), sym("i32"), sym("iv"), 0]],
                vec![
                    sym("store"),
                    sym("i32"),
                    sym("nonce"),
                    4,
                    vec![
                        sym("trunc"),
                        sym("i32"),
                        vec![
                            sym("xor"),
                            vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("iv"), 4]],
                            vec![
                                sym("zext"),
                                sym("i64"),
                                vec![sym("bswap32"), vec![sym("trunc"), sym("i32"), vec![sym("shr"), sym("full_pn"), 32]]]
                            ]
                        ]
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    sym("nonce"),
                    8,
                    vec![
                        sym("trunc"),
                        sym("i32"),
                        vec![
                            sym("xor"),
                            vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("iv"), 8]],
                            vec![sym("zext"), sym("i64"), vec![sym("bswap32"), vec![sym("trunc"), sym("i32"), sym("full_pn")]]]
                        ]
                    ]
                ],
                vec![
                    sym("if"),
                    vec![
                        sym("and"),
                        vec![sym("or"), vec![sym("=="), sym("suite"), 1], vec![sym("=="), sym("suite"), 2]],
                        vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0]
                    ],
                    vec![
                        sym("let"),
                        vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 112]]],
                        vec![
                            sym("$x3"),
                            sym("ctx"),
                            0,
                            sym("kp"),
                            8,
                            vec![sym("ptr->i64"), sym("nonce")],
                            16,
                            sym("op"),
                            24,
                            sym("hdr_len"),
                            32,
                            vec![sym("+"), sym("sp"), sym("hdr_len")],
                            40,
                            sym("pt_len"),
                            48,
                            vec![sym("+"), sym("op"), sym("hdr_len")],
                            56,
                            vec![sym("+"), sym("sp"), vec![sym("+"), sym("hdr_len"), sym("pt_len")]],
                            64,
                            1,
                            72,
                            sym("fl"),
                            80,
                            12,
                            88,
                            sym("cep"),
                            96,
                            sym("cmode"),
                            104,
                            0
                        ],
                        vec![
                            sym("set!"),
                            sym("ok"),
                            vec![sym("call"), "rt_w1d_aes_gcm_hw_cached", sym("ctx"), sym("suite"), sym("cmode"), sym("pt_len")]
                        ]
                    ],
                    vec![
                        sym("set!"),
                        sym("ok"),
                        vec![
                            sym("call"),
                            "rt_w1d_sslot_quic_aead",
                            sym("suite"),
                            sym("fl"),
                            sym("kp"),
                            sym("cep"),
                            sym("cmode"),
                            vec![sym("ptr->i64"), sym("nonce")],
                            sym("op"),
                            sym("hdr_len"),
                            vec![sym("+"), sym("sp"), sym("hdr_len")],
                            sym("pt_len"),
                            vec![sym("+"), sym("op"), sym("hdr_len")],
                            vec![sym("+"), sym("sp"), vec![sym("+"), sym("hdr_len"), sym("pt_len")]],
                            1
                        ]
                    ]
                ],
                vec![sym("set!"), sym("aead_ran"), 1]
            ],
            vec![
                sym("impl"),
                vec![sym("wasm32"), vec![sym("progn")]],
                vec![
                    sym("portable"),
                    vec![sym("set!"), sym("mc"), vec![sym("$x6"), vec![sym("sym-addr"), "rt_multicore_active"], 0]]
                ]
            ],
            vec![
                sym("if"),
                vec![
                    sym("and"),
                    vec![sym("!="), sym("cep"), 0],
                    vec![sym("or"), vec![sym("!="), sym("cmode"), 2], vec![sym("!="), sym("mc"), 0]]
                ],
                vec![
                    sym("if"),
                    vec![sym("and"), vec![sym("=="), sym("cmode"), 1], vec![sym("=="), sym("aead_ran"), 0]],
                    vec![sym("call-void"), "rt_w1d_sslot_gcm_abort", sym("cep")],
                    vec![sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
                ]
            ],
            vec![
                sym("if"),
                vec![sym("=="), sym("basep"), vec![sym("ptr->i64"), sym("rawbuf")]],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96]
            ],
            vec![sym("store-rel"), sym("i64"), sym("nonce"), 0, 0],
            vec![sym("store-rel"), sym("i64"), sym("nonce"), 8, 0],
            vec![sym("store-rel"), sym("i64"), sym("mask"), 0, 0],
            vec![sym("store-rel"), sym("i64"), sym("mask"), 8, 0],
            vec![
                sym("$x11"),
                vec![sym("=="), sym("ok"), 1],
                vec![
                    sym("store"),
                    sym("i64"),
                    vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("-"), sym("pkt_len"), 16]]],
                    0,
                    sym("full_pn")
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("-"), sym("pkt_len"), 8]]],
                    0,
                    vec![sym("trunc"), sym("i32"), sym("hdr_len")]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("-"), sym("pkt_len"), 4]]],
                    0,
                    vec![sym("trunc"), sym("i32"), sym("pt_len")]
                ],
                vec![sym("ret"), 1]
            ],
            vec![sym("call-void"), "rt_w1d_sslot_zero_bytes", sym("optr"), sym("pkt_len")],
            vec![sym("ret"), 0]
        ]
    ]]]]]
}

/// Zero-allocation QUIC v1 packet open builtin entrypoints (`secret-slot-quic-1rtt-open-into`).
// local
fn xa_air_rt_w1d_sslot_quic_open_into() -> Val {
    vec![vec![sym("routine"), "rt_w1d_sslot_quic_open_into", vec![
        vec![sym("affine"), sym("i64")],
        vec![sym("dst"), sym("val")],
        vec![sym("suitev"), sym("val")],
        vec![sym("hv"), sym("val")],
        vec![sym("largestv"), sym("val")],
        vec![sym("pnoffv"), sym("val")],
        vec![sym("pkt"), sym("val")],
        vec![sym("pktlenv"), sym("val")]
    ], sym("->"), vec![sym("val")], vec![
        sym("$x9"),
        vec![
            sym("dw"),
            vec![sym("val->i64"), sym("dst")],
            sym("sw"),
            vec![sym("val->i64"), sym("pkt")],
            sym("ws"),
            vec![sym("val->i64"), sym("suitev")],
            sym("wh"),
            vec![sym("val->i64"), sym("hv")],
            sym("wo"),
            vec![sym("val->i64"), sym("pnoffv")],
            sym("wl"),
            vec![sym("val->i64"), sym("pktlenv")]
        ],
        vec![
            sym("$x16"),
            vec![sym("!="), vec![sym("and"), sym("dw"), 7], 5],
            "rt_w1d_err_not_u8v_val",
            sym("dw")
        ],
        vec![
            sym("$x16"),
            vec![sym("!="), vec![sym("and"), vec![sym("$x6"), sym("dw"), -5], 248], 248],
            "rt_w1d_err_not_u8v_val",
            sym("dw")
        ],
        vec![
            sym("$x16"),
            vec![sym("!="), vec![sym("and"), sym("sw"), 7], 5],
            "rt_w1d_err_not_u8v_val",
            sym("sw")
        ],
        vec![
            sym("$x16"),
            vec![sym("!="), vec![sym("and"), vec![sym("$x6"), sym("sw"), -5], 248], 248],
            "rt_w1d_err_not_u8v_val",
            sym("sw")
        ],
        vec![
            sym("$x11"),
            vec![
                sym("!="),
                vec![
                    sym("and"),
                    vec![sym("or"), vec![sym("or"), sym("ws"), sym("wh")], vec![sym("or"), sym("wo"), sym("wl")]],
                    7
                ],
                0
            ],
            vec![sym("call-void"), "rt_err_not_num"],
            vec![sym("ret"), vec![None]]
        ],
        vec![
            sym("$x8"),
            vec![
                sym("largest"),
                vec![sym("call"), "rt_w1d_val_to_i64", sym("largestv")],
                sym("suite"),
                vec![sym("sar"), sym("ws"), 3],
                sym("h"),
                vec![sym("sar"), sym("wh"), 3],
                sym("pn_off"),
                vec![sym("sar"), sym("wo"), 3],
                sym("pkt_len"),
                vec![sym("sar"), sym("wl"), 3],
                sym("dlen"),
                vec![sym("$x6"), sym("dw"), 3],
                sym("srclen"),
                vec![sym("$x6"), sym("sw"), 3],
                sym("u32lim"),
                vec![sym("shl"), 1, 32]
            ],
            vec![
                sym("$x11"),
                vec![
                    sym("or"),
                    vec![sym("<"), sym("suite"), 1],
                    vec![sym(">"), sym("suite"), 3],
                    vec![sym("<"), sym("largest"), -1],
                    vec![sym(">="), sym("largest"), vec![sym("shl"), 1, 62]]
                ],
                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                vec![sym("ret"), vec![None]]
            ],
            vec![
                sym("$x16"),
                vec![
                    sym("or"),
                    vec![sym("<"), sym("pn_off"), 1],
                    vec![sym("<"), sym("pkt_len"), 0],
                    vec![sym(">"), sym("pkt_len"), sym("srclen")],
                    vec![sym(">"), sym("pkt_len"), sym("dlen")]
                ],
                "rt_prim_oob_val"
            ],
            vec![
                sym("$x11"),
                vec![
                    sym("or"),
                    vec![sym(">="), sym("pn_off"), vec![sym("-"), sym("u32lim"), 4]],
                    vec![sym(">="), sym("pkt_len"), sym("u32lim")]
                ],
                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aead_too_long"]],
                vec![sym("ret"), vec![None]]
            ],
            vec![
                sym("$x9"),
                vec![
                    sym("sb"),
                    vec![sym("tc-load"), sym("sandbox")],
                    sym("reuse"),
                    0,
                    sym("obj"),
                    0,
                    sym("dobj"),
                    vec![sym("-"), vec![sym("val->i64"), sym("dst")], 5]
                ],
                vec![
                    sym("$x15"),
                    vec![
                        sym("and"),
                        vec![sym("!="), sym("affine"), 0],
                        vec![sym("!="), sym("sb"), 2],
                        vec![
                            sym("or"),
                            vec![
                                sym("and"),
                                vec![sym("=="), vec![sym("tc-load"), sym("arena-base")], 0],
                                vec![
                                    sym("and"),
                                    vec![sym("u>="), sym("dobj"), vec![sym("tc-load"), sym("nursery-start")]],
                                    vec![sym("u<"), sym("dobj"), vec![sym("tc-load"), sym("nursery-end")]]
                                ]
                            ],
                            vec![sym("=="), vec![sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1]
                        ]
                    ],
                    sym("reuse"),
                    1
                ],
                vec![
                    sym("$x11"),
                    vec![
                        sym("or"),
                        vec![sym("<"), sym("pkt_len"), 21],
                        vec![sym(">"), sym("pn_off"), vec![sym("-"), sym("pkt_len"), 20]]
                    ],
                    vec![
                        sym("if"),
                        vec![sym("and"), vec![sym("=="), sym("reuse"), 1], vec![sym(">"), sym("pkt_len"), 0]],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sslot_zero_bytes",
                            vec![sym("i64->ptr"), vec![sym("+"), vec![sym("val->i64"), sym("dst")], 11]],
                            sym("pkt_len")
                        ]
                    ],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), sym("sb"), 2],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        vec![
                            sym("+"),
                            vec![sym("+"), 2, vec![sym("shr"), sym("pkt_len"), 4]],
                            vec![
                                sym("$x13"),
                                sym("reuse"),
                                vec![sym("shr"), vec![sym("and"), vec![sym("+"), sym("dlen"), 23], -8], 6],
                                0
                            ]
                        ]
                    ]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), sym("reuse"), 1],
                    vec![sym("set!"), sym("obj"), vec![sym("-"), vec![sym("val->i64"), sym("dst")], 5]],
                    vec![
                        sym("$x9"),
                        vec![sym("total"), vec![sym("and"), vec![sym("+"), sym("dlen"), 23], -8]],
                        vec![sym("set!"), sym("obj"), vec![sym("call"), "rt_alloc", sym("total")]],
                        vec![
                            sym("$x9"),
                            vec![sym("dsrc"), vec![sym("-"), vec![sym("val->i64"), sym("dst")], 5]],
                            vec![
                                sym("memcpy"),
                                vec![sym("i64->ptr"), vec![sym("+"), sym("obj"), 8]],
                                vec![sym("i64->ptr"), vec![sym("+"), sym("dsrc"), 8]],
                                vec![sym("-"), sym("total"), 8]
                            ],
                            vec![
                                sym("store"),
                                sym("i64"),
                                vec![sym("i64->ptr"), sym("obj")],
                                0,
                                vec![sym("and"), vec![sym("$x6"), sym("dsrc"), 0], -5]
                            ]
                        ]
                    ]
                ],
                vec![
                    sym("let*"),
                    vec![
                        vec![sym("res"), sym("val"), vec![sym("i64->val"), vec![sym("or"), sym("obj"), 5]]],
                        vec![
                            sym("$x2"),
                            sym("sp"),
                            vec![sym("+"), vec![sym("val->i64"), sym("pkt")], 11],
                            sym("op"),
                            vec![sym("+"), vec![sym("val->i64"), sym("res")], 11],
                            sym("rc"),
                            vec![
                                sym("call"),
                                "rt_w1d_sslot_quic_open_exec",
                                sym("suite"),
                                sym("h"),
                                sym("largest"),
                                sym("pn_off"),
                                sym("sp"),
                                sym("op"),
                                sym("pkt_len")
                            ]
                        ]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("<"), sym("rc"), 0],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![sym("$x14"), vec![sym("=="), sym("rc"), 1], sym("res")],
                    vec![sym("ret"), vec![None]]
                ]
            ]
        ]
    ]], vec![
        sym("routine"),
        "rt_b_secret_slot_quic_1rtt_open_into",
        vec![
            vec![sym("dst"), sym("val")],
            vec![sym("suite"), sym("val")],
            vec![sym("h"), sym("val")],
            vec![sym("largest"), sym("val")],
            vec![sym("pnoff"), sym("val")],
            vec![sym("pkt"), sym("val")],
            vec![sym("pktlen"), sym("val")]
        ],
        sym("val"),
        vec![
            sym("tailcall"),
            "rt_w1d_sslot_quic_open_into",
            0,
            sym("dst"),
            sym("suite"),
            sym("h"),
            sym("largest"),
            sym("pnoff"),
            sym("pkt"),
            sym("pktlen")
        ]
    ], vec![
        sym("routine"),
        "rt_fbip_secret_slot_quic_1rtt_open_into",
        vec![
            vec![sym("dst"), sym("val")],
            vec![sym("suite"), sym("val")],
            vec![sym("h"), sym("val")],
            vec![sym("largest"), sym("val")],
            vec![sym("pnoff"), sym("val")],
            vec![sym("pkt"), sym("val")],
            vec![sym("pktlen"), sym("val")]
        ],
        sym("val"),
        vec![
            sym("tailcall"),
            "rt_w1d_sslot_quic_open_into",
            1,
            sym("dst"),
            sym("suite"),
            sym("h"),
            sym("largest"),
            sym("pnoff"),
            sym("pkt"),
            sym("pktlen")
        ]
    ]]
}

/// Pre-expanded HW AES-GCM cache-HIT dispatcher + fast SecretSlot AES-128/256-ECB raw and string builtins.
// local
fn xa_air_rt_w1d_sslot_ecb_routines() -> Val {
    vec![vec![
        sym("routine"),
        "rt_w1d_aes_gcm_hw_cached",
        vec![vec![sym("ctx"), sym("ptr")], vec![sym("$x7"), sym("alg"), sym("cmode"), sym("plen")]],
        sym("->"),
        vec![sym("i64")],
        vec![sym("attrs"), sym("noguard"), sym("no-tc")],
        vec![
            sym("impl"),
            vec![
                sym("x86-64"),
                vec![
                    sym("if"),
                    vec![sym("and"), vec![sym("=="), sym("cmode"), 2], vec![sym("<"), sym("plen"), 256]],
                    vec![
                        sym("if"),
                        vec![sym("=="), sym("alg"), 1],
                        vec![sym("ret"), vec![sym("call"), "rt_aead_aes128_gcm_fast_hw", vec![sym("ptr->i64"), sym("ctx")]]],
                        vec![sym("ret"), vec![sym("call"), "rt_aead_aes256_gcm_fast_hw", vec![sym("ptr->i64"), sym("ctx")]]]
                    ]
                ]
            ],
            vec![sym("portable"), vec![sym("progn")]]
        ],
        vec![
            sym("if"),
            vec![sym("=="), sym("alg"), 1],
            vec![sym("ret"), vec![sym("call"), "rt_aead_aes128_gcm_hw", vec![sym("ptr->i64"), sym("ctx")]]],
            vec![sym("ret"), vec![sym("call"), "rt_aead_aes256_gcm_hw", vec![sym("ptr->i64"), sym("ctx")]]]
        ]
    ], vec![
        sym("routine"),
        "rt_w1d_sslot_ecb_exec_slow",
        vec![vec![sym("$x7"), sym("alg"), sym("h"), sym("fl"), sym("bp"), sym("op")]],
        sym("->"),
        vec![sym("i64")],
        vec![sym("attrs"), sym("noguard"), sym("noinline")],
        vec![
            sym("let"),
            vec![
                vec![
                    sym("$x2"),
                    sym("wantk"),
                    vec![sym("if"), vec![sym("=="), sym("alg"), 5], 16, 32],
                    sym("nr"),
                    vec![sym("if"), vec![sym("=="), sym("alg"), 5], 10, 14]
                ],
                vec![sym("kbuf"), sym("ptr"), vec![sym("alloca"), 96]],
                vec![sym("info"), sym("ptr"), vec![sym("alloca"), 16]],
                vec![sym("c5"), sym("i64"), 0]
            ],
            vec![
                sym("impl"),
                vec![sym("x86-64"), vec![sym("set!"), sym("c5"), 1]],
                vec![sym("aarch64"), vec![sym("set!"), sym("c5"), 1]],
                vec![sym("portable"), vec![sym("set!"), sym("c5"), 0]]
            ],
            vec![
                sym("if"),
                vec![sym("and"), vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0], vec![sym("!="), sym("c5"), 0]],
                vec![
                    sym("$x9"),
                    vec![
                        sym("klen"),
                        vec![
                            sym("call"),
                            "rt_w1d_sslot_gcm_acquire",
                            sym("h"),
                            sym("alg"),
                            sym("fl"),
                            sym("kbuf"),
                            sym("info")
                        ]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("!="), sym("klen"), sym("wantk")],
                        vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 96],
                        vec![sym("ret"), -1]
                    ],
                    vec![
                        sym("let"),
                        vec![
                            vec![
                                sym("$x2"),
                                sym("cep"),
                                vec![sym("load"), sym("i64"), sym("info"), 0],
                                sym("cmode"),
                                vec![sym("load"), sym("i64"), sym("info"), 8]
                            ],
                            vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]],
                            vec![sym("mc"), sym("i64"), 0]
                        ],
                        vec![
                            sym("$x3"),
                            sym("ctx"),
                            0,
                            vec![sym("ptr->i64"), sym("kbuf")],
                            8,
                            sym("bp"),
                            16,
                            sym("op"),
                            24,
                            sym("cep"),
                            32,
                            sym("cmode")
                        ],
                        vec![
                            sym("if"),
                            vec![sym("=="), sym("alg"), 5],
                            vec![sym("call"), "rt_aead_aes128_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]],
                            vec![sym("call"), "rt_aead_aes256_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]]
                        ],
                        vec![
                            sym("impl"),
                            vec![sym("wasm32"), vec![sym("progn")]],
                            vec![
                                sym("portable"),
                                vec![sym("set!"), sym("mc"), vec![sym("$x6"), vec![sym("sym-addr"), "rt_multicore_active"], 0]]
                            ]
                        ],
                        vec![
                            sym("if"),
                            vec![
                                sym("and"),
                                vec![sym("!="), sym("cep"), 0],
                                vec![sym("or"), vec![sym("!="), sym("cmode"), 2], vec![sym("!="), sym("mc"), 0]]
                            ],
                            vec![sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
                        ],
                        vec![
                            sym("if"),
                            vec![sym("!="), sym("cmode"), 2],
                            vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 32]
                        ],
                        vec![sym("ret"), 1]
                    ]
                ]
            ],
            vec![
                sym("$x9"),
                vec![sym("kp"), vec![sym("call"), "rt_w1d_sslot_borrow", sym("h"), sym("wantk"), sym("kbuf")]],
                vec![sym("$x14"), vec![sym("=="), sym("kp"), 0], -1],
                vec![
                    sym("$x12"),
                    vec![sym("and"), sym("fl"), 2],
                    vec![
                        sym("let"),
                        vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]]],
                        vec![sym("$x3"), sym("ctx"), 0, sym("kp"), 8, sym("bp"), 16, sym("op"), 24, 0, 32, 0],
                        vec![
                            sym("if"),
                            vec![sym("=="), sym("alg"), 5],
                            vec![sym("call"), "rt_aead_aes128_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]],
                            vec![sym("call"), "rt_aead_aes256_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]]
                        ]
                    ],
                    vec![
                        sym("progn"),
                        vec![sym("call-void"), "rt_w1d_aes_ecb_enc_sw_run", sym("kp"), sym("nr"), sym("bp"), sym("op")],
                        vec![sym("call-void"), "rt_w1d_aes_scrub_stack"]
                    ]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), sym("kp"), vec![sym("ptr->i64"), sym("kbuf")]],
                    vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 32]
                ],
                vec![sym("ret"), 1]
            ]
        ]
    ], vec![
        sym("routine"),
        "rt_w1d_sslot_ecb_exec",
        vec![vec![sym("$x7"), sym("alg"), sym("h"), sym("bp"), sym("op"), sym("olen")]],
        sym("i64"),
        vec![sym("$x14"), vec![sym("<="), sym("h"), 0], -1],
        vec![
            sym("$x8"),
            vec![
                sym("f0"),
                vec![
                    sym("load-acq"),
                    sym("i64"),
                    vec![sym("i64->ptr"), vec![sym("val->i64"), vec![sym("data"), "rt_d_aead_hw_flags"]]],
                    0
                ],
                sym("fl"),
                vec![sym("$x12"), sym("f0"), sym("f0"), vec![sym("call"), "rt_w1d_aead_hw_flags"]],
                sym("fast_arch"),
                0,
                sym("mc"),
                1
            ],
            vec![
                sym("impl"),
                vec![sym("x86-64"), vec![sym("set!"), sym("fast_arch"), 1]],
                vec![sym("aarch64"), vec![sym("set!"), sym("fast_arch"), 1]],
                vec![sym("portable"), vec![sym("set!"), sym("fast_arch"), 0]]
            ],
            vec![
                sym("impl"),
                vec![sym("wasm32"), vec![sym("progn")]],
                vec![
                    sym("portable"),
                    vec![sym("set!"), sym("mc"), vec![sym("$x6"), vec![sym("sym-addr"), "rt_multicore_active"], 0]]
                ]
            ],
            vec![
                sym("if"),
                vec![
                    sym("and"),
                    vec![sym("!="), sym("fast_arch"), 0],
                    vec![sym("=="), sym("mc"), 0],
                    vec![sym("!="), vec![sym("and"), sym("fl"), 2], 0]
                ],
                vec![
                    sym("let*"),
                    vec![
                        vec![sym("hdr"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("call"), "rt_w1d_sslot_hdr"]]],
                        vec![
                            sym("$x2"),
                            sym("ctbl"),
                            vec![sym("load-acq"), sym("i64"), sym("hdr"), 32],
                            sym("tbl"),
                            vec![sym("load-acq"), sym("i64"), sym("hdr"), 8]
                        ]
                    ],
                    vec![
                        sym("if"),
                        vec![sym("and"), vec![sym("!="), sym("ctbl"), 0], vec![sym("!="), sym("tbl"), 0]],
                        vec![
                            sym("$x9"),
                            vec![sym("sh"), 0],
                            vec![
                                sym("impl"),
                                vec![sym("wasm32"), vec![sym("progn")]],
                                vec![
                                    sym("portable"),
                                    vec![
                                        sym("$x9"),
                                        vec![sym("b"), vec![sym("tc-load"), sym("base")]],
                                        vec![
                                            sym("set!"),
                                            sym("sh"),
                                            vec![sym("and"), vec![sym("+"), vec![sym("shr"), sym("b"), 14], vec![sym("shr"), sym("b"), 18]], 15]
                                        ]
                                    ]
                                ]
                            ],
                            vec![
                                sym("let*"),
                                vec![
                                    vec![
                                        sym("ep"),
                                        sym("i64"),
                                        vec![
                                            sym("+"),
                                            vec![sym("+"), sym("ctbl"), vec![sym("shl"), sym("sh"), 15]],
                                            vec![sym("shl"), vec![sym("and"), vec![sym("+"), sym("h"), sym("alg")], 15], 11]
                                        ]
                                    ],
                                    vec![sym("e"), sym("ptr"), vec![sym("i64->ptr"), sym("ep")]]
                                ],
                                vec![
                                    sym("if"),
                                    vec![
                                        sym("and"),
                                        vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 0], sym("h")],
                                        vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 8], sym("alg")],
                                        vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 24], sym("fl")],
                                        vec![sym("=="), vec![sym("load"), sym("i64"), sym("e"), 16], 2]
                                    ],
                                    vec![
                                        sym("let"),
                                        vec![
                                            vec![
                                                sym("sp"),
                                                sym("ptr"),
                                                vec![
                                                    sym("i64->ptr"),
                                                    vec![sym("+"), sym("tbl"), vec![sym("shl"), vec![sym("and"), sym("h"), 4095], 7]]
                                                ]
                                            ]
                                        ],
                                        vec![
                                            sym("if"),
                                            vec![sym("=="), vec![sym("load"), sym("i64"), sym("sp"), 0], vec![sym("shr"), sym("h"), 12]],
                                            vec![
                                                sym("let"),
                                                vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]]],
                                                vec![
                                                    sym("$x3"),
                                                    sym("ctx"),
                                                    0,
                                                    0,
                                                    8,
                                                    sym("bp"),
                                                    16,
                                                    sym("op"),
                                                    24,
                                                    sym("ep"),
                                                    32,
                                                    vec![sym("if"), vec![sym("=="), sym("olen"), 5], 6, 2]
                                                ],
                                                vec![
                                                    sym("if"),
                                                    vec![sym("=="), sym("alg"), 5],
                                                    vec![sym("call"), "rt_aead_aes128_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]],
                                                    vec![sym("call"), "rt_aead_aes256_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]]
                                                ],
                                                vec![sym("ret"), 1]
                                            ],
                                            vec![sym("ret"), -1]
                                        ]
                                    ]
                                ]
                            ]
                        ]
                    ]
                ]
            ],
            vec![
                sym("if"),
                vec![sym("=="), sym("olen"), 16],
                vec![
                    sym("tailcall"),
                    "rt_w1d_sslot_ecb_exec_slow",
                    sym("alg"),
                    sym("h"),
                    sym("fl"),
                    sym("bp"),
                    sym("op")
                ],
                vec![
                    sym("let*"),
                    vec![
                        vec![sym("tmp"), sym("ptr"), vec![sym("alloca"), 16]],
                        vec![
                            sym("rc"),
                            sym("i64"),
                            vec![
                                sym("call"),
                                "rt_w1d_sslot_ecb_exec_slow",
                                sym("alg"),
                                sym("h"),
                                sym("fl"),
                                sym("bp"),
                                vec![sym("ptr->i64"), sym("tmp")]
                            ]
                        ]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("<"), sym("rc"), 0],
                        vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("tmp"), 16],
                        vec![sym("ret"), -1]
                    ],
                    vec![
                        sym("store"),
                        sym("i32"),
                        vec![sym("i64->ptr"), sym("op")],
                        0,
                        vec![sym("load"), sym("i32"), sym("tmp"), 0]
                    ],
                    vec![
                        sym("store"),
                        sym("i8"),
                        vec![sym("i64->ptr"), sym("op")],
                        4,
                        vec![sym("load"), sym("i8"), sym("tmp"), 4]
                    ],
                    vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("tmp"), 16],
                    vec![sym("ret"), 1]
                ]
            ]
        ]
    ], vec![
        sym("routine"),
        "rt_w1d_sslot_ecb_str_slow",
        vec![vec![sym("$x7"), sym("alg"), sym("h")], vec![sym("blk"), sym("val")]],
        sym("->"),
        vec![sym("val")],
        vec![sym("attrs"), sym("noguard"), sym("noinline")],
        vec![
            sym("if"),
            vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
            vec![sym("call-void"), "rt_w1d_sb_charge", 4]
        ],
        vec![
            sym("let*"),
            vec![
                vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 16]],
                vec![
                    sym("rc"),
                    sym("i64"),
                    vec![
                        sym("call"),
                        "rt_w1d_sslot_ecb_exec",
                        sym("alg"),
                        sym("h"),
                        vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("blk")], 2], 16],
                        vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("out")], 2], 16],
                        16
                    ]
                ]
            ],
            vec![
                sym("$x11"),
                vec![sym("<"), sym("rc"), 0],
                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                vec![sym("ret"), vec![None]]
            ],
            vec![sym("ret"), sym("out")]
        ]
    ], vec![
        sym("routine"),
        "rt_w1d_sslot_ecb_str",
        vec![vec![sym("alg"), sym("i64")], vec![sym("hv"), sym("val")], vec![sym("blk"), sym("val")]],
        sym("val"),
        vec![
            sym("$x9"),
            vec![sym("wh"), vec![sym("val->i64"), sym("hv")], sym("wb"), vec![sym("val->i64"), sym("blk")]],
            vec![
                sym("$x11"),
                vec![sym("!="), vec![sym("and"), sym("wh"), 7], 0],
                vec![sym("call-void"), "rt_err_not_num"],
                vec![sym("ret"), vec![None]]
            ],
            vec![
                sym("$x11"),
                vec![sym("!="), vec![sym("and"), sym("wb"), 7], 2],
                vec![sym("call-void"), "rt_err_not_str"],
                vec![sym("ret"), vec![None]]
            ],
            vec![
                sym("$x11"),
                vec![sym("!="), vec![sym("$x6"), vec![sym("-"), sym("wb"), 2], 8], 16],
                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                vec![sym("ret"), vec![None]]
            ],
            vec![
                sym("$x8"),
                vec![
                    sym("h"),
                    vec![sym("sar"), sym("wh"), 3],
                    sym("hp0"),
                    vec![sym("hp-get")],
                    sym("lim"),
                    vec![sym("hl-get")],
                    sym("nxt"),
                    vec![sym("+"), sym("hp0"), 40]
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                        vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                        vec![sym("u<"), sym("nxt"), sym("hp0")],
                        vec![sym("u>"), sym("nxt"), sym("lim")]
                    ],
                    "rt_w1d_sslot_ecb_str_slow",
                    sym("alg"),
                    sym("h"),
                    sym("blk")
                ],
                vec![sym("hp-set"), sym("nxt")],
                vec![
                    sym("let"),
                    vec![vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]]],
                    vec![sym("$x3"), sym("op"), 0, 10256, 8, 16, 32, 0],
                    vec![
                        sym("$x11"),
                        vec![
                            sym("<"),
                            vec![
                                sym("call"),
                                "rt_w1d_sslot_ecb_exec",
                                sym("alg"),
                                sym("h"),
                                vec![sym("+"), vec![sym("-"), sym("wb"), 2], 16],
                                vec![sym("+"), sym("hp0"), 16],
                                16
                            ],
                            0
                        ],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![sym("ret"), vec![sym("i64->val"), vec![sym("or"), sym("hp0"), 2]]]
                ]
            ]
        ]
    ], vec![
        sym("routine"),
        "rt_b_secret_slot_aes256_ecb",
        vec![vec![sym("hv"), sym("val")], vec![sym("blk"), sym("val")]],
        sym("val"),
        vec![sym("tailcall"), "rt_w1d_sslot_ecb_str", 6, sym("hv"), sym("blk")]
    ]]
}

/// Zero-allocation FBIP `!u8-vec` SecretSlot ECB/HP & word builtins (`secret-slot-aes{128,256}-ecb-into`, `-ecb-u64`, `-hp-mask5`).
// local
fn xa_air_rt_w1d_sslot_ecb_into_routines() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_sslot_ecb_into",
            vec![
                vec![sym("$x7"), sym("affine"), sym("alg")],
                vec![sym("dst"), sym("val")],
                vec![sym("hv"), sym("val")],
                vec![sym("src"), sym("val")],
                vec![sym("olenv"), sym("val")]
            ],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("dw"),
                    vec![sym("val->i64"), sym("dst")],
                    sym("sw"),
                    vec![sym("val->i64"), sym("src")],
                    sym("wh"),
                    vec![sym("val->i64"), sym("hv")],
                    sym("wo"),
                    vec![sym("val->i64"), sym("olenv")]
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("dw"), 7], 5],
                        vec![sym("!="), vec![sym("and"), vec![sym("$x6"), sym("dw"), -5], 248], 248]
                    ],
                    "rt_w1d_err_not_u8v_val",
                    sym("dw")
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("sw"), 7], 5],
                        vec![sym("!="), vec![sym("and"), vec![sym("$x6"), sym("sw"), -5], 248], 248]
                    ],
                    "rt_w1d_err_not_u8v_val",
                    sym("sw")
                ],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("and"), vec![sym("or"), sym("wh"), sym("wo")], 7], 0],
                    vec![sym("call-void"), "rt_err_not_num"],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x9"),
                    vec![
                        sym("h"),
                        vec![sym("sar"), sym("wh"), 3],
                        sym("olen"),
                        vec![sym("sar"), sym("wo"), 3],
                        sym("dlen"),
                        vec![sym("$x6"), sym("dw"), 3],
                        sym("slen"),
                        vec![sym("$x6"), sym("sw"), 3]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("and"), vec![sym("!="), sym("olen"), 5], vec![sym("!="), sym("olen"), 16]],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("$x16"),
                        vec![sym("or"), vec![sym("<"), sym("slen"), 16], vec![sym("<"), sym("dlen"), sym("olen")]],
                        "rt_prim_oob_val"
                    ],
                    vec![
                        sym("$x9"),
                        vec![
                            sym("sb"),
                            vec![sym("tc-load"), sym("sandbox")],
                            sym("reuse"),
                            0,
                            sym("obj"),
                            0,
                            sym("dobj"),
                            vec![sym("-"), vec![sym("val->i64"), sym("dst")], 5]
                        ],
                        vec![
                            sym("$x15"),
                            vec![
                                sym("and"),
                                vec![sym("!="), sym("affine"), 0],
                                vec![sym("!="), sym("sb"), 2],
                                vec![
                                    sym("or"),
                                    vec![
                                        sym("and"),
                                        vec![sym("=="), vec![sym("tc-load"), sym("arena-base")], 0],
                                        vec![
                                            sym("and"),
                                            vec![sym("u>="), sym("dobj"), vec![sym("tc-load"), sym("nursery-start")]],
                                            vec![sym("u<"), sym("dobj"), vec![sym("tc-load"), sym("nursery-end")]]
                                        ]
                                    ],
                                    vec![sym("=="), vec![sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1]
                                ]
                            ],
                            sym("reuse"),
                            1
                        ],
                        vec![
                            sym("if"),
                            vec![sym("=="), sym("sb"), 2],
                            vec![
                                sym("call-void"),
                                "rt_w1d_sb_charge",
                                vec![
                                    sym("+"),
                                    4,
                                    vec![
                                        sym("$x13"),
                                        sym("reuse"),
                                        vec![sym("shr"), vec![sym("and"), vec![sym("+"), sym("dlen"), 23], -8], 6],
                                        0
                                    ]
                                ]
                            ]
                        ],
                        vec![
                            sym("if"),
                            vec![sym("=="), sym("reuse"), 1],
                            vec![sym("set!"), sym("obj"), vec![sym("-"), vec![sym("val->i64"), sym("dst")], 5]],
                            vec![
                                sym("$x9"),
                                vec![sym("total"), vec![sym("and"), vec![sym("+"), sym("dlen"), 23], -8]],
                                vec![sym("set!"), sym("obj"), vec![sym("call"), "rt_alloc", sym("total")]],
                                vec![
                                    sym("$x9"),
                                    vec![sym("dsrc"), vec![sym("-"), vec![sym("val->i64"), sym("dst")], 5]],
                                    vec![
                                        sym("memcpy"),
                                        vec![sym("i64->ptr"), vec![sym("+"), sym("obj"), 8]],
                                        vec![sym("i64->ptr"), vec![sym("+"), sym("dsrc"), 8]],
                                        vec![sym("-"), sym("total"), 8]
                                    ],
                                    vec![
                                        sym("store"),
                                        sym("i64"),
                                        vec![sym("i64->ptr"), sym("obj")],
                                        0,
                                        vec![sym("and"), vec![sym("$x6"), sym("dsrc"), 0], -5]
                                    ]
                                ]
                            ]
                        ],
                        vec![
                            sym("let"),
                            vec![vec![sym("res"), sym("val"), vec![sym("i64->val"), vec![sym("or"), sym("obj"), 5]]]],
                            vec![
                                sym("$x11"),
                                vec![
                                    sym("<"),
                                    vec![
                                        sym("call"),
                                        "rt_w1d_sslot_ecb_exec",
                                        sym("alg"),
                                        sym("h"),
                                        vec![sym("+"), vec![sym("val->i64"), sym("src")], 11],
                                        vec![sym("+"), vec![sym("val->i64"), sym("res")], 11],
                                        sym("olen")
                                    ],
                                    0
                                ],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                                vec![sym("ret"), vec![None]]
                            ],
                            vec![sym("ret"), sym("res")]
                        ]
                    ]
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_secret_slot_aes128_ecb_into",
            vec![
                vec![sym("dst"), sym("val")],
                vec![sym("h"), sym("val")],
                vec![sym("src"), sym("val")],
                vec![sym("olen"), sym("val")]
            ],
            sym("val"),
            vec![sym("tailcall"), "rt_w1d_sslot_ecb_into", 0, 5, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        vec![
            sym("routine"),
            "rt_fbip_secret_slot_aes128_ecb_into",
            vec![
                vec![sym("dst"), sym("val")],
                vec![sym("h"), sym("val")],
                vec![sym("src"), sym("val")],
                vec![sym("olen"), sym("val")]
            ],
            sym("val"),
            vec![sym("tailcall"), "rt_w1d_sslot_ecb_into", 1, 5, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        vec![
            sym("routine"),
            "rt_b_secret_slot_aes256_ecb_into",
            vec![
                vec![sym("dst"), sym("val")],
                vec![sym("h"), sym("val")],
                vec![sym("src"), sym("val")],
                vec![sym("olen"), sym("val")]
            ],
            sym("val"),
            vec![sym("tailcall"), "rt_w1d_sslot_ecb_into", 0, 6, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        vec![
            sym("routine"),
            "rt_fbip_secret_slot_aes256_ecb_into",
            vec![
                vec![sym("dst"), sym("val")],
                vec![sym("h"), sym("val")],
                vec![sym("src"), sym("val")],
                vec![sym("olen"), sym("val")]
            ],
            sym("val"),
            vec![sym("tailcall"), "rt_w1d_sslot_ecb_into", 1, 6, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sslot_ecb_word",
            vec![
                vec![sym("mask5"), sym("i64")],
                vec![sym("hv"), sym("val")],
                vec![sym("src"), sym("val")],
                vec![sym("offv"), sym("val")]
            ],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("wh"),
                    vec![sym("val->i64"), sym("hv")],
                    sym("ws"),
                    vec![sym("val->i64"), sym("src")],
                    sym("wo"),
                    vec![sym("val->i64"), sym("offv")]
                ],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("and"), vec![sym("or"), sym("wh"), sym("wo")], 7], 0],
                    vec![sym("call-void"), "rt_err_not_num"],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x9"),
                    vec![sym("tag"), vec![sym("and"), sym("ws"), 7], sym("slen"), 0, sym("sbase"), 0],
                    vec![
                        sym("if"),
                        vec![sym("=="), sym("tag"), 2],
                        vec![
                            sym("progn"),
                            vec![
                                sym("$x10"),
                                sym("slen"),
                                vec![sym("$x6"), vec![sym("-"), sym("ws"), 2], 8],
                                sym("sbase"),
                                vec![sym("+"), vec![sym("-"), sym("ws"), 2], 16]
                            ]
                        ],
                        vec![
                            sym("if"),
                            vec![
                                sym("and"),
                                vec![sym("=="), sym("tag"), 5],
                                vec![sym("=="), vec![sym("and"), vec![sym("$x6"), sym("ws"), -5], 248], 248]
                            ],
                            vec![
                                sym("progn"),
                                vec![
                                    sym("$x10"),
                                    sym("slen"),
                                    vec![sym("$x6"), sym("ws"), 3],
                                    sym("sbase"),
                                    vec![sym("+"), sym("ws"), 11]
                                ]
                            ],
                            vec![
                                sym("progn"),
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                                vec![sym("ret"), vec![None]]
                            ]
                        ]
                    ],
                    vec![
                        sym("$x9"),
                        vec![sym("h"), vec![sym("sar"), sym("wh"), 3], sym("off"), vec![sym("sar"), sym("wo"), 3]],
                        vec![
                            sym("$x16"),
                            vec![
                                sym("or"),
                                vec![sym("<"), sym("off"), 0],
                                vec![sym("<"), sym("slen"), 16],
                                vec![sym(">"), sym("off"), vec![sym("-"), sym("slen"), 16]]
                            ],
                            "rt_prim_oob_val"
                        ],
                        vec![
                            sym("if"),
                            vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                            vec![sym("call-void"), "rt_w1d_sb_charge", 4]
                        ],
                        vec![
                            sym("let"),
                            vec![vec![sym("out16"), sym("ptr"), vec![sym("alloca"), 16]]],
                            vec![sym("$x3"), sym("out16"), 0, 0, 8, 0],
                            vec![
                                sym("$x9"),
                                vec![
                                    sym("rc"),
                                    vec![
                                        sym("call"),
                                        "rt_w1d_sslot_ecb_exec",
                                        5,
                                        sym("h"),
                                        vec![sym("+"), sym("sbase"), sym("off")],
                                        vec![sym("ptr->i64"), sym("out16")],
                                        vec![sym("$x12"), sym("mask5"), 5, 16]
                                    ],
                                    sym("w"),
                                    vec![sym("load"), sym("i64"), sym("out16"), 0]
                                ],
                                vec![sym("store-rel"), sym("i64"), sym("out16"), 0, 0],
                                vec![sym("store-rel"), sym("i64"), sym("out16"), 8, 0],
                                vec![sym("fence")],
                                vec![
                                    sym("$x11"),
                                    vec![sym("<"), sym("rc"), 0],
                                    vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_sslot_bad"]],
                                    vec![sym("ret"), vec![None]]
                                ],
                                vec![
                                    sym("$x12"),
                                    sym("mask5"),
                                    vec![
                                        sym("ret"),
                                        vec![sym("fix-word"), vec![sym("shl"), vec![sym("and"), sym("w"), 1099511627775], 3]]
                                    ],
                                    vec![sym("tailcall"), "rt_w1d_u64_to_val", sym("w")]
                                ]
                            ]
                        ]
                    ]
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_secret_slot_aes128_ecb_u64",
            vec![vec![sym("hv"), sym("val")], vec![sym("src"), sym("val")], vec![sym("offv"), sym("val")]],
            sym("val"),
            vec![sym("tailcall"), "rt_w1d_sslot_ecb_word", 0, sym("hv"), sym("src"), sym("offv")]
        ],
        vec![
            sym("routine"),
            "rt_b_secret_slot_aes128_hp_mask5",
            vec![vec![sym("hv"), sym("val")], vec![sym("src"), sym("val")], vec![sym("offv"), sym("val")]],
            sym("val"),
            vec![sym("tailcall"), "rt_w1d_sslot_ecb_word", 1, sym("hv"), sym("src"), sym("offv")]
        ]
    ]
}

/// Native fast stack-only HKDF-SHA256 expand and TLS 1.3 HKDF-Expand-Label string builtins.
// local
fn xa_air_rt_w1d_hkdf_builtins() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_hkdf_expand_slow",
            vec![vec![sym("prk"), sym("val")], vec![sym("info"), sym("val")], vec![sym("olen"), sym("i64")]],
            sym("->"),
            vec![sym("val")],
            vec![sym("attrs"), sym("noguard"), sym("noinline")],
            vec![
                sym("if"),
                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                vec![
                    sym("$x8"),
                    vec![
                        sym("p0"),
                        vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("prk")], 2], 8],
                        sym("i0"),
                        vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("info")], 2], 8]
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        vec![
                            sym("+"),
                            2,
                            vec![
                                sym("shr"),
                                vec![
                                    sym("+"),
                                    vec![sym("if"), vec![sym(">"), sym("p0"), 64], sym("p0"), 0],
                                    vec![sym("*"), vec![sym("shr"), vec![sym("+"), sym("olen"), 31], 5], vec![sym("+"), sym("i0"), 64]]
                                ],
                                6
                            ]
                        ]
                    ]
                ]
            ],
            vec![
                sym("let*"),
                vec![
                    vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", sym("olen")]],
                    vec![
                        sym("$x2"),
                        sym("pk"),
                        vec![sym("-"), vec![sym("val->i64"), sym("prk")], 2],
                        sym("ik"),
                        vec![sym("-"), vec![sym("val->i64"), sym("info")], 2]
                    ]
                ],
                vec![
                    sym("$x11"),
                    vec![
                        sym("<"),
                        vec![
                            sym("call"),
                            "rt_zc_hkdf_sha256_expand_raw",
                            vec![sym("+"), sym("pk"), 16],
                            vec![sym("$x6"), sym("pk"), 8],
                            vec![sym("+"), sym("ik"), 16],
                            vec![sym("$x6"), sym("ik"), 8],
                            vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("out")], 2], 16],
                            sym("olen")
                        ],
                        0
                    ],
                    vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_hkdf_bad_arg"]],
                    vec![sym("ret"), vec![None]]
                ],
                vec![sym("ret"), sym("out")]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_hkdf_sha256_expand",
            vec![vec![sym("prk"), sym("val")], vec![sym("info"), sym("val")], vec![sym("olenv"), sym("val")]],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("wp"),
                    vec![sym("val->i64"), sym("prk")],
                    sym("wi"),
                    vec![sym("val->i64"), sym("info")],
                    sym("wo"),
                    vec![sym("val->i64"), sym("olenv")]
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("wp"), 7], 2],
                        vec![sym("!="), vec![sym("and"), sym("wi"), 7], 2]
                    ],
                    "rt_w1d_err_not_str_val"
                ],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("and"), sym("wo"), 7], 0],
                    vec![sym("call-void"), "rt_err_not_num"],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x9"),
                    vec![sym("olen"), vec![sym("sar"), sym("wo"), 3]],
                    vec![
                        sym("$x11"),
                        vec![sym("or"), vec![sym("<"), sym("olen"), 0], vec![sym(">"), sym("olen"), 8160]],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_hkdf_bad_arg"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("total"),
                            vec![sym("and"), vec![sym("+"), sym("olen"), 24], -8],
                            sym("hp0"),
                            vec![sym("hp-get")],
                            sym("nxt"),
                            vec![sym("+"), sym("hp0"), sym("total")]
                        ],
                        vec![
                            sym("$x16"),
                            vec![
                                sym("or"),
                                vec![sym(">"), sym("olen"), 256],
                                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                                vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                                vec![sym("u<"), sym("nxt"), sym("hp0")],
                                vec![sym("u>"), sym("nxt"), vec![sym("hl-get")]]
                            ],
                            "rt_w1d_hkdf_expand_slow",
                            sym("prk"),
                            sym("info"),
                            sym("olen")
                        ],
                        vec![sym("hp-set"), sym("nxt")],
                        vec![
                            sym("let"),
                            vec![
                                vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]],
                                vec![sym("$x2"), sym("pk"), vec![sym("-"), sym("wp"), 2], sym("ik"), vec![sym("-"), sym("wi"), 2]]
                            ],
                            vec![
                                sym("$x3"),
                                sym("op"),
                                0,
                                vec![sym("or"), vec![sym("shl"), sym("total"), 8], 16],
                                8,
                                sym("olen"),
                                vec![sym("-"), sym("total"), 8],
                                0
                            ],
                            vec![
                                sym("$x11"),
                                vec![
                                    sym("<"),
                                    vec![
                                        sym("call"),
                                        "rt_zc_hkdf_sha256_expand_raw",
                                        vec![sym("+"), sym("pk"), 16],
                                        vec![sym("$x6"), sym("pk"), 8],
                                        vec![sym("+"), sym("ik"), 16],
                                        vec![sym("$x6"), sym("ik"), 8],
                                        vec![sym("+"), sym("hp0"), 16],
                                        sym("olen")
                                    ],
                                    0
                                ],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_hkdf_bad_arg"]],
                                vec![sym("ret"), vec![None]]
                            ],
                            vec![sym("ret"), vec![sym("i64->val"), vec![sym("or"), sym("hp0"), 2]]]
                        ]
                    ]
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_w1d_hkdf_expand_label_slow",
            vec![
                vec![sym("sec"), sym("val")],
                vec![sym("lbl"), sym("val")],
                vec![sym("ctx"), sym("val")],
                vec![sym("olen"), sym("i64")]
            ],
            sym("->"),
            vec![sym("val")],
            vec![sym("attrs"), sym("noguard"), sym("noinline")],
            vec![
                sym("if"),
                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                vec![
                    sym("$x8"),
                    vec![
                        sym("s0"),
                        vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("sec")], 2], 8],
                        sym("l0"),
                        vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("lbl")], 2], 8],
                        sym("c0"),
                        vec![sym("$x6"), vec![sym("-"), vec![sym("val->i64"), sym("ctx")], 2], 8]
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        vec![
                            sym("+"),
                            3,
                            vec![
                                sym("shr"),
                                vec![
                                    sym("+"),
                                    vec![sym("if"), vec![sym(">"), sym("s0"), 64], sym("s0"), 0],
                                    vec![
                                        sym("*"),
                                        vec![sym("shr"), vec![sym("+"), sym("olen"), 31], 5],
                                        vec![sym("+"), vec![sym("+"), sym("l0"), sym("c0")], 74]
                                    ]
                                ],
                                6
                            ]
                        ]
                    ]
                ]
            ],
            vec![
                sym("let*"),
                vec![
                    vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", sym("olen")]],
                    vec![sym("args"), sym("ptr"), vec![sym("alloca"), 64]],
                    vec![
                        sym("$x2"),
                        sym("sk"),
                        vec![sym("-"), vec![sym("val->i64"), sym("sec")], 2],
                        sym("lk"),
                        vec![sym("-"), vec![sym("val->i64"), sym("lbl")], 2],
                        sym("ck"),
                        vec![sym("-"), vec![sym("val->i64"), sym("ctx")], 2]
                    ]
                ],
                vec![
                    sym("$x3"),
                    sym("args"),
                    0,
                    vec![sym("+"), sym("sk"), 16],
                    8,
                    vec![sym("$x6"), sym("sk"), 8],
                    16,
                    vec![sym("+"), sym("lk"), 16],
                    24,
                    vec![sym("$x6"), sym("lk"), 8],
                    32,
                    vec![sym("+"), sym("ck"), 16],
                    40,
                    vec![sym("$x6"), sym("ck"), 8],
                    48,
                    vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("out")], 2], 16],
                    56,
                    sym("olen")
                ],
                vec![
                    sym("$x11"),
                    vec![sym("<"), vec![sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", sym("args")], 0],
                    vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_hkdf_bad_arg"]],
                    vec![sym("ret"), vec![None]]
                ],
                vec![sym("ret"), sym("out")]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_hkdf_sha256_expand_label",
            vec![
                vec![sym("sec"), sym("val")],
                vec![sym("lbl"), sym("val")],
                vec![sym("ctx"), sym("val")],
                vec![sym("olenv"), sym("val")]
            ],
            sym("val"),
            vec![
                sym("$x9"),
                vec![
                    sym("ws"),
                    vec![sym("val->i64"), sym("sec")],
                    sym("wl"),
                    vec![sym("val->i64"), sym("lbl")],
                    sym("wc"),
                    vec![sym("val->i64"), sym("ctx")],
                    sym("wo"),
                    vec![sym("val->i64"), sym("olenv")]
                ],
                vec![
                    sym("$x16"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("ws"), 7], 2],
                        vec![
                            sym("or"),
                            vec![sym("!="), vec![sym("and"), sym("wl"), 7], 2],
                            vec![sym("!="), vec![sym("and"), sym("wc"), 7], 2]
                        ]
                    ],
                    "rt_w1d_err_not_str_val"
                ],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("and"), sym("wo"), 7], 0],
                    vec![sym("call-void"), "rt_err_not_num"],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x8"),
                    vec![
                        sym("olen"),
                        vec![sym("sar"), sym("wo"), 3],
                        sym("sk"),
                        vec![sym("-"), sym("ws"), 2],
                        sym("lk"),
                        vec![sym("-"), sym("wl"), 2],
                        sym("ck"),
                        vec![sym("-"), sym("wc"), 2],
                        sym("llen"),
                        vec![sym("$x6"), sym("lk"), 8],
                        sym("clen"),
                        vec![sym("$x6"), sym("ck"), 8]
                    ],
                    vec![
                        sym("$x11"),
                        vec![
                            sym("or"),
                            vec![sym("<"), sym("olen"), 0],
                            vec![sym(">"), sym("olen"), 8160],
                            vec![sym("<"), sym("llen"), 1],
                            vec![sym(">"), sym("llen"), 249],
                            vec![sym(">"), sym("clen"), 255]
                        ],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_hkdf_bad_arg"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("total"),
                            vec![sym("and"), vec![sym("+"), sym("olen"), 24], -8],
                            sym("hp0"),
                            vec![sym("hp-get")],
                            sym("nxt"),
                            vec![sym("+"), sym("hp0"), sym("total")]
                        ],
                        vec![
                            sym("$x16"),
                            vec![
                                sym("or"),
                                vec![sym(">"), sym("olen"), 256],
                                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                                vec![sym("!="), vec![sym("tc-load"), sym("arena-depth")], 0],
                                vec![sym("u<"), sym("nxt"), sym("hp0")],
                                vec![sym("u>"), sym("nxt"), vec![sym("hl-get")]]
                            ],
                            "rt_w1d_hkdf_expand_label_slow",
                            sym("sec"),
                            sym("lbl"),
                            sym("ctx"),
                            sym("olen")
                        ],
                        vec![sym("hp-set"), sym("nxt")],
                        vec![
                            sym("let"),
                            vec![
                                vec![sym("op"), sym("ptr"), vec![sym("i64->ptr"), sym("hp0")]],
                                vec![sym("args"), sym("ptr"), vec![sym("alloca"), 64]]
                            ],
                            vec![
                                sym("$x3"),
                                sym("op"),
                                0,
                                vec![sym("or"), vec![sym("shl"), sym("total"), 8], 16],
                                8,
                                sym("olen"),
                                vec![sym("-"), sym("total"), 8],
                                0
                            ],
                            vec![
                                sym("$x3"),
                                sym("args"),
                                0,
                                vec![sym("+"), sym("sk"), 16],
                                8,
                                vec![sym("$x6"), sym("sk"), 8],
                                16,
                                vec![sym("+"), sym("lk"), 16],
                                24,
                                sym("llen"),
                                32,
                                vec![sym("+"), sym("ck"), 16],
                                40,
                                sym("clen"),
                                48,
                                vec![sym("+"), sym("hp0"), 16],
                                56,
                                sym("olen")
                            ],
                            vec![
                                sym("$x11"),
                                vec![sym("<"), vec![sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", sym("args")], 0],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_hkdf_bad_arg"]],
                                vec![sym("ret"), vec![None]]
                            ],
                            vec![sym("ret"), vec![sym("i64->val"), vec![sym("or"), sym("hp0"), 2]]]
                        ]
                    ]
                ]
            ]
        ]
    ]
}

/// Constant-time keyed HMAC-SHA384 midstate builtins (`bytes-hmac-sha384-init`, `bytes-hmac-sha384-mac`), parsed
/// from a compact source string for zero static .bss growth. Uses AVX-512VL / BMI2 / ARMv8.2 SHA-512 leaves + SW fallback.
/// Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_hmac384_routines_0() -> Val {
    vec![
        31078196345532968,
        33600475964252261,
        15025275005789233,
        32487735572771377,
        11303117550020191,
        11666318468084851,
        27619970328569888,
        30511586957355884,
        12701735112960800,
        27347191335493694,
        31364808069772404,
        9052710647199079,
        17206429805340968,
        28746063345166368,
        11593388733505644,
        17214093201582112,
        30518463015952445,
        29400251390632480,
        30507458488251745,
        33321109838062447,
        11294330311488888,
        15315364513739888,
        27619910137094196,
        31642984422337388,
        32132265940164649,
        11294360224756837,
        9074411871168105,
        30511586794692904,
        9052485929480736,
        17237216130918696,
        9126412000897056,
        27417917472928290,
        31362892174602549,
        9701439369866083,
        17501418159089696,
        11668511855490665,
        9128284775014944,
        9052490224463979,
        11585732068340264,
        12785586698135584,
        32125669863944054,
        32474506253000564,
        27689216896229736,
        9045078373003116,
        9125312501675123,
        31369239078709614,
        9605769224352885,
        26850286406431858,
        29400251104324968,
        27411233778447201,
        11294331423121252,
        33258166199066665,
        32757922264607841,
        29114441382720116,
        31364807818109301,
        11661911921026418,
        12785586698135584,
        32125669863944054,
        30506449962950516,
        11294331389637471,
        32125669814329700,
        27423367785373556,
        15819092153032547,
        32474507056930612,
        32132265939640948,
        30515219325285477,
        31369239078709545,
        9605769224352885,
        34166633993827442,
        27423367786358132,
        15819092153032547,
        9698145380949812,
        9140675751192608,
        33249408412574070,
        16176170359876705,
        33258166958893088,
        14696524431584353,
        9052457361828640,
        11294416198706216,
        28268861235150113,
        9052515998594848,
        26868156335139122,
        32213927062679927,
        32777951110983263,
        11578322932096882,
        11294425974319136,
        31639718939619432,
        30434659903301421,
        12785568557591913,
        33898081618781543,
        31639684763885684,
        11585769662652464,
        11294683358308384,
        27432954505817896,
        11659674120626284,
        9119801085536553,
        17237216131706664,
        31362664612767776,
        28268862493451361,
        11595587761237858,
        32695216228083744,
        9117568898706787,
        28197394158285409,
        13546161100320869,
        30997691473862697,
        11593733386564728,
        33898081971152928,
        11586023942004852,
        31075975797155872,
        17214093201582112,
        30449202658549821,
        31069394530754927,
        14109111321846372,
        9069287908581417,
        33816751962614568,
        30248802588303414,
        11585795079615008,
        12785586698135584,
        32125669863944054,
        32474506253000564,
        29117685289934690,
        14109118564409957,
        11294674819164192,
        9135169506927987,
        13827666186616360,
        9060435913947186,
        11585731040389424,
        32762642567276841,
        11294683626938401,
        32125669998354787,
        27408017925562228,
        13827605928045676,
        11294360224741426,
        11294657622274672,
        9135178327617640,
        10177217761146990,
        14696524061619064,
        29309073529781805,
        14390614882332784,
        9068910287665464,
        14694084387549745,
        28555588823232544,
        9135246979113332,
        33282411122288936,
        9133020994890849,
        11585769310285928,
        28547892241836329,
        27992639003437684,
        11294675020292210,
        9114278953774177,
        11294360225592626,
        9133043677689449,
        31593561262025000,
        30506457592001140,
        11294407691681325,
        32125669814329700,
        27417917471874932,
        9700344149063731,
        29317516172536105,
        9133043677687907,
        31593561262025000,
        30506457592001140,
        11294407691681325,
        32125669814329700,
        27423367785373556,
        32778015450816355,
        9052456015700595,
        30240006584411176,
        27432987451533344,
        9064607553301868,
        11595587761300843,
        9054650597665568,
        9052511983922031,
        10177218917788779,
        15798244493768312,
        12710493725597737,
        17501392070912032,
        32780217440548457,
        31640784242614313,
        27425583061295967,
        29308806201155684,
        31279083688063075,
        31362642012757872,
        9064607551349857,
        11600058670670696,
        11294360341604896,
        32774381926380911,
        12723782249095282,
        12147543822856254,
        11600058670608160,
        28548991753464105,
        27992605923308397,
        31091381873680498,
        11593388988637283,
        11294360476987680,
        30153273841313385,
        15817785274688876,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        26795309717874803,
        31642983152968050,
        11294657588521760,
        15315364513739888,
        9052770526240820,
        28826068683667508,
        28548180006021152,
        30724891056545902,
        32405328270421349,
        14696524061635171,
        30153498459913773,
        31073763766315376,
        29404411799873833,
        9073342294617193,
        9052520591728746,
        30161941376279592,
        28254628854898807,
        27992604846483744,
        11294360228995186,
        29590492638311539,
        32216172403373110,
        13827949525671979,
        11294639246620722,
        9138501244317560,
        9052456992338031,
        9118741425320744,
        32197493457696361,
        32210709204986400,
        26863719606086432,
        10177217756211555,
        15798238874645112,
        30792291960498473,
        32780217445085283,
        14696211842408560,
        27986305084825641,
        32216172403390832,
        9130844743475243,
        9137393137955894,
        27412096730346550,
        28263425116040300,
        13923525718057504,
        13850966339313508,
        30227152718946098,
        31653245115966067,
        17501418159089696,
        32197493457696361,
        27910141289504809,
        29677425913523297,
        33600475964252260,
        15025275005789233,
        27988533991911985,
        32774414938567531,
        31653245115968370,
        12147542593910304,
        17501418159089696,
        32197493457696361,
        9052520591728681,
        30506375987603761,
        9117603259100524,
        28201886443401762,
        34444831894102367,
        28839512992871013,
        14109424502382626,
        28554489311606325,
        11586054208299124,
        32132265939642665,
        9118724144788847,
        28201886443401762,
        32474502762686559,
        30785450347290984,
        9701409622549345,
        9068188396955680,
        9130813252727923,
        33054757356924013,
        11586010939875188,
        30443417207141920,
        28754600427943013,
        11294407691673648,
        15315236586352492,
        12723782249095220,
        33258167076155454,
        14696524431584353,
        9114351732795424,
        32474507024560674,
        29378066756493672,
        32483290449862519,
        11593388732786978,
        29590522497081385,
        13924370546177078,
        13623087319097394,
        9126412000897056,
        28201886443401762,
        14127854172795743,
        27422259685058655,
        9052456015262567,
        32774381958820648,
        31362935157170290,
        11593466209395043,
        30236992501981225,
        31569317215891488,
        32197493457121908,
        11294360225461792,
        32774381959934067,
        12723782249095282,
        32777680494817342,
        33816751962138992,
        33258167041990706,
        14696524431584353,
        9114351732795424,
        32474507024560674,
        30222491686625640,
        32492149688314146,
        28552570920251424,
        11595695263870559,
        30522912702734377,
        15249359641258016,
        11294623291416628,
        9073342294552161,
        13846289219677293,
        9074411871152434,
        30511586794692904,
        11585760719877152,
        11294683358308384,
        31560873343479080,
        14696524061635188,
        30716448413335085,
        31647415520536944,
        29598992378916896,
        32216172773323830,
        32780217439954976,
        15253664035925855,
        29598991149246761,
        30716219852595302,
        11597881122121068,
        31075975797155872,
        32210693289027616,
        9116486679928933,
        9052511983908969,
        9060115054092909,
        9117568898725416,
        15878186523260456,
        31645182289391904,
        9052456132571764,
        28554795668436520,
        29590483830712352,
        30716133836398648,
        9066783879949410,
        9117568898725416,
        15878186523260456,
        31645182289391904,
        11585786774319732,
        32210693289027616,
        9116486679928933,
        9052511983908969,
        14129963169768045,
        28254628860012576,
        29590483830712352,
        30716133836398648,
        11595669214229616,
        31371761667285033,
        27977580848113010,
        11600058667002144,
        14672344540933408,
        27425584370425912,
        9116486679928932,
        9052511983908969,
        15819912659628141,
        14487320499595561,
        15235294494354720,
        15516549451423796,
        9060216871067698,
        9060114195030064,
        13564813198243385,
        14127835898716212,
        9060191385432096,
        15323212660564520,
        11600067608780852,
        31369548449982761,
        9119801085554279,
        31073763799875112,
        28548991753465888,
        27704533961433965,
        32216173561015148,
        11586028169882912,
        28555886338058272,
        12229268422008948,
        30716418213440800,
        32695215897601388,
        15878186523850098,
        9056849616252960,
        28548188595171633,
        33816751962138990,
        9125312506699828,
        14127764196387949,
        31371760358140216,
        9064607551350130,
        13846289169801837,
        32413740916809778,
        15315236604243828,
        9125312506699828,
        32477546799968817,
        11294407692149111,
        9054650597402739,
        14127764196387949,
        11585730973280568,
        30506375987603753,
        32474576057409644,
        27689216896229736,
        27408022068490092,
        9044798224038006,
        32774414943679603,
        9064607553301874,
        12701736219992685,
        11294361420242993,
        9130821838665764,
        28254628854898736,
        27704532800006432,
        15797959968975724,
        9117568898705440,
        30507518316000873,
        15253662942634091,
        9117568898705440,
        30507518316000873,
        14109110210469995,
        28254628854898740,
        27704532800006432,
        9052503410764652,
        27425583061283379,
        30716181084708964,
        11595669213768802,
        31362642009404448,
        9064607551349857,
        13568112727974509,
        30506375987603753,
        9117603259100524,
        28201886443401762,
        34444831894102367,
        28839512992871013,
        9125312506699810,
        32132265940628017,
        14696524061635685,
        11294648932122157,
        26868170511905391,
        11585769314083439,
        31569315986221353,
        28548142445392495,
        31075975797155872,
        28548991753464105,
        27992606007911277,
        9133043683106930
    ]
}

/// Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_hmac384_routines_1() -> Val {
    vec![
        28826068683666486,
        30519282718615584,
        11602262268866149,
        11294430269286432,
        32202991148753518,
        15516782239182112,
        30506375987603753,
        9117603259100524,
        28201886443401762,
        14127854172795743,
        28815396952629855,
        9132970713555564,
        28746054750990445,
        11294361420243052,
        31367005717423475,
        9126395119149171,
        11585731040404078,
        11949927976935465,
        9127481729099808,
        9056849616975465,
        31367007008287853,
        31645216497281395,
        9133043677688436,
        31593561262025000,
        30716142190359156,
        11586049812734064,
        9062690838814761,
        9054650597928820,
        14127764196387949,
        27689454040787256,
        31632363056408608,
        32202991148741686,
        13851786879136800,
        27689479877699881,
        31632363056408608,
        30514141288477750,
        11596688530568224,
        29598992110067753,
        28554455421558886,
        9052494805147757,
        31351612684509233,
        16932618224871456,
        13846289202901536,
        9062386113718578,
        9052456016163890,
        17237216130918696,
        9052494523166240,
        33530850287383336,
        14390882231218281,
        30724891056091186,
        30716456751820133,
        32215863036439650,
        9069223420849781,
        30514141288474928,
        11585790788398624,
        17495568178292768,
        11593389877588512,
        31634518895831072,
        9125312506699897,
        28554456332529773,
        33816751962138989,
        9125312506699828,
        15817785274623346,
        32210693283913769,
        30716181084708965,
        9129666496130146,
        11294361184594280,
        29590492638311539,
        30236992501462070,
        9129666491918368,
        27689479877699896,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        26795309717874803,
        30511857629097058,
        11294674735276066,
        15315364513739888,
        11658587297095732,
        9126385140526624,
        30724891056107627,
        30716456751820133,
        32215863036439650,
        9069223420849781,
        11602262268848432,
        11294430269286432,
        33539640823652457,
        16932618208307560,
        9052520624187680,
        9118741425320744,
        30507518316000873,
        32477546803699819,
        11294407692149111,
        15315236586352492,
        29590548221468724,
        33816751962138921,
        11602185898963762,
        14768795476306217,
        14672344540933408,
        9052520591728696,
        9118741425320744,
        30507518316000873,
        11294390441025643,
        14696555088409442,
        11585795348771104,
        31634518895831072,
        11294674735276153,
        31651779396662384,
        9052503477875316,
        27412096730346550,
        28263425116040300,
        13923525718057504,
        13850966339313508,
        26867028004593458,
        32197493456530534,
        17501418159089696,
        30507518316000873,
        30511585933928811,
        10177217760881440,
        13546434898966904,
        30515194881384489,
        9122786423873637,
        32777713473894452,
        14696523931939439,
        17501150830471200,
        9054650597799024,
        29944578013689199,
        29590233711784224,
        31632363056408608,
        27425583061283894,
        32405030944972900,
        11585731879268963,
        9063491111757856,
        9052456016683113,
        33263990949897000,
        32776588196342127,
        28536034978527071,
        31369502585218145,
        32404954441671263,
        28552570920268387,
        28554489311620703,
        12723782249095284,
        31287842137273918,
        31348676205944946,
        11585730956520034,
        33055108365297961,
        32125669881047412,
        32784560712474484,
        27973145224770405,
        14698492117676895,
        11294331136732511,
        13903824384455464,
        11659639894587442,
        33249675942111264,
        27432953242545249,
        9070387420209260,
        27432987456141096,
        9064607553301868,
        14128060649534579,
        11294653590546744,
        15315364513341814,
        11585998340038708,
        9066785351673888,
        17206429806128936,
        33531137949247520,
        11595587756957811,
        27347191670581280,
        15516778241221742,
        9605510365061161,
        26850286406431858,
        32773617136857701,
        27433225055138655,
        33816751962137196,
        9074411871155761,
        12710492769887272,
        9052494524282656,
        11602262268848440,
        13923525718057504,
        26849392886046564,
        26797538772346995,
        9698188078637410,
        9069287908581417,
        29317516294645800,
        9052779148946800,
        30513819036772716,
        30997609856722733,
        29308767306806392,
        11585769695096944,
        11294683358308384,
        27432954505817896,
        11659674120626284,
        9119801085536553,
        17237216131706664,
        31362664612767776,
        28268862493451361,
        11595587761237858,
        32695216228083744,
        9117568898706787,
        28197394158285409,
        13546161100320869,
        30997691473862697,
        11593733386564728,
        33898081971152928,
        11586023942004852,
        31075975797155872,
        17214093201582112,
        30449202658549821,
        31069394530754927,
        14109111321846372,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        32195248316703347,
        9054650592552295,
        9132992188915762,
        12710492769887272,
        9052494523889440,
        11585731040389432,
        9416653303980073,
        27910142552272672,
        32776588196867169,
        30506360054772575,
        15819911316336492,
        32211464985585961,
        31639718943680367,
        33898082876093229,
        14487320499595636,
        17501150830471200,
        13634391405393008,
        14698482433531945,
        15819911681030196,
        9052485930202656,
        31279050473698088,
        14696524061635701,
        11294648932122157,
        9060458596168303,
        9052456015702322,
        31287841266345000,
        33258165913526387,
        14696524431584353,
        13903824384455456,
        9052494519416882,
        11294377387257199,
        15315364513341814,
        9052723549642804,
        11294662046263602,
        12785539801948205,
        33054756380764478,
        9052456166107508,
        27412390016545832,
        26868156335156332,
        27423367785361783,
        15819092153032547,
        32193027785973556,
        9054650592556897,
        9052511983924079,
        13827928246725416,
        15331745429727542,
        9052520293691168,
        11585730806116207,
        41
    ]
}

/// Unpack and parse `xa-air-rt-w1d-hmac384-routines` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_hmac384_routines() -> Val {
    xa_air_rt_w1d_parse7(xa_append_fast(xa_air_rt_w1d_hmac384_routines_0(), xa_air_rt_w1d_hmac384_routines_1()))
}

/// Unexpanded compact keyed HMAC-SHA256, HMAC-SHA384, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list.
// local
fn xa_air_rt_w1d_hmac_raw() -> Val {
    xa_air_rt_w1d_concat(
        vec![
            xa_air_rt_w1d_hmac_init_raw_routine(),
            xa_air_rt_w1d_hmac_init_builtin(),
            xa_air_rt_w1d_hmac_mac_raw_routine(),
            xa_air_rt_w1d_hmac_mac_builtin(),
            xa_air_rt_w1d_hmac384_routines(),
            xa_air_rt_w1d_sha256_midstate_routines(),
            xa_air_rt_w1d_sha256_from_mid_raw_routine(),
            xa_air_rt_w1d_sha256_from_mid_builtin(),
            xa_air_rt_w1d_sha256_slice_builtin(),
            xa_air_rt_w1d_sslot_quic_cache(),
            xa_air_rt_w1d_sslot_quic_ops(),
            xa_air_rt_w1d_sslot_quic_seal_exec(),
            xa_air_rt_w1d_sslot_quic_seal_into(),
            xa_air_rt_w1d_sslot_quic_open_exec(),
            xa_air_rt_w1d_sslot_quic_open_into(),
            xa_air_rt_w1d_sslot_ecb_routines(),
            xa_air_rt_w1d_sslot_ecb_into_routines(),
            xa_air_rt_w1d_hkdf_builtins()
        ]
    )
}

/// Complete keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (eagerly expanded).
pub fn xa_air_rt_w1d_hmac_routines() -> Val {
    xa_air_rt_w1n_expand_list(xa_air_rt_w1d_hmac_raw(), None, xa_air_rt_w1n_stmpl(), None)
}

/// Lazy keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (expanded on demand).
pub fn xa_air_rt_w1d_hmac_routines_lazy() -> Val {
    xa_air_rt_w1n_lazy_list(xa_air_rt_w1d_hmac_raw(), sym("w2p"), None, None)
}

