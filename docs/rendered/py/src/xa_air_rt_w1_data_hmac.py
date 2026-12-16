# [Alien pure view (python) | 24 fns, 0 structs | 0 effectful]
from __future__ import annotations
# Alien semantics helpers used below
class _AlSym:  # an Alien symbol: interned by name, so == / is / case compare symbols by name (never equal to a string)
    __slots__ = ("name",)
    def __init__(self, name): self.name = name
    def __repr__(self): return self.name
_al_syms = {}
def sym(s): return _al_syms.setdefault(s, _AlSym(s))

# Static error strings for invalid midstate/block arguments passed to HMAC-SHA256 and SHA-256 midstate builtins.
def xa_air_rt_w1d_hmac_data():
    return [
        [
            sym("data"),
            "rt_d_hmac_sha256_bad_st",
            "string",
            "bytes-hmac-sha256-mac: state must be 64 bytes\n"
        ],
        [
            sym("data"),
            "rt_d_hmac_sha384_bad_st",
            "string",
            "bytes-hmac-sha384-mac: state must be 128 bytes\n"
        ],
        [
            sym("data"),
            "rt_d_sha256_mid_bad_blk",
            "string",
            "bytes-sha256-midstate: input length must be a positive multiple of 64\n"
        ],
        [
            sym("data"),
            "rt_d_sha256_mid_bad_arg",
            "string",
            "bytes-sha256-from-midstate: invalid state, prefix, or output length\n"
        ],
        [
            sym("data"),
            "rt_d_sha256_slice_bad_arg",
            "string",
            "bytes-sha256-slice: invalid offset, length, or total size\n"
        ],
        [sym("data"), "rt_d_cc_bad_key", "string", "bytes-chacha20: key must be 32 bytes\n"],
        [sym("data"), "rt_d_cc_bad_nonce", "string", "bytes-chacha20: nonce must be 12 bytes\n"],
        [sym("data"), "rt_d_cc_bad_ctr", "string", "bytes-chacha20: counter out of u32 range\n"],
        [sym("data"), "rt_d_cc_ctr_ovf", "string", "bytes-chacha20: counter overflow\n"],
        [
            sym("data"),
            "rt_d_hkdf_bad_arg",
            "string",
            "bytes-hkdf-sha256: invalid label, context, or output length\n"
        ]
    ]

# Precompute 64-byte opaque HMAC-SHA256 midstate `ipad_st[32] || opad_st[32]` into `out_obj + 16`, wiping scratch.
# local
def xa_air_rt_w1d_hmac_init_raw_routine():
    return [
        [
            sym("routine"),
            "rt_w1d_hmac_sha256_init_raw",
            [[sym("$x7"), sym("kp"), sym("klen"), sym("out_obj")]],
            sym("val"),
            [
                sym("call-void"),
                "rt_w1d_hmac_sha256_midstate_raw",
                sym("kp"),
                sym("klen"),
                [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16]]
            ],
            [
                sym("if"),
                [sym("=="), [sym("call"), "rt_w1d_sha256_hw_flag"], 0],
                [sym("call-void"), "rt_w1d_aes_scrub_stack"]
            ],
            [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2]]]
        ]
    ]

# Frameless tailcall entrypoint `bytes-hmac-sha256-init(key) -> str(64)` plus GC-safe slow/sandbox helper.
# local
def xa_air_rt_w1d_hmac_init_builtin():
    return [
        [
            sym("routine"),
            "rt_w1d_hmac_sha256_init_slow",
            [[sym("key"), sym("val")]],
            sym("val"),
            [
                sym("if"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                [
                    sym("$x8"),
                    [
                        sym("klen0"),
                        [sym("$x6"), [sym("-"), [sym("val->i64"), sym("key")], 2], 8],
                        sym("kcost"),
                        [sym("select"), [sym(">"), sym("klen0"), 64], sym("klen0"), 0]
                    ],
                    [sym("call-void"), "rt_w1d_sb_charge", [sym("+"), 2, [sym("shr"), sym("kcost"), 6]]]
                ]
            ],
            [
                sym("let*"),
                [
                    [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 64]],
                    [
                        sym("$x2"),
                        sym("ok"),
                        [sym("-"), [sym("val->i64"), sym("key")], 2],
                        sym("klen"),
                        [sym("$x6"), sym("ok"), 8],
                        sym("oo"),
                        [sym("-"), [sym("val->i64"), sym("out")], 2]
                    ]
                ],
                [sym("tailcall"), "rt_w1d_hmac_sha256_init_raw", [sym("+"), sym("ok"), 16], sym("klen"), sym("oo")]
            ]
        ],
        [
            sym("routine"),
            "rt_b_bytes_hmac_sha256_init",
            [[sym("key"), sym("val")]],
            sym("val"),
            [
                sym("$x9"),
                [sym("wk"), [sym("val->i64"), sym("key")]],
                [sym("$x16"), [sym("!="), [sym("and"), sym("wk"), 7], 2], "rt_w1d_err_not_str_val"],
                [
                    sym("$x8"),
                    [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 88]],
                    [
                        sym("$x16"),
                        [
                            sym("or"),
                            [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                            [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                            [sym("u<"), sym("nxt"), sym("hp0")],
                            [sym("u>"), sym("nxt"), sym("lim")]
                        ],
                        "rt_w1d_hmac_sha256_init_slow",
                        sym("key")
                    ],
                    [sym("hp-set"), sym("nxt")],
                    [
                        sym("let*"),
                        [
                            [sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]],
                            [sym("$x2"), sym("ok"), [sym("-"), sym("wk"), 2], sym("klen"), [sym("$x6"), sym("ok"), 8]]
                        ],
                        [sym("$x3"), sym("op"), 0, 22544, 8, 64, 80, 0],
                        [sym("tailcall"), "rt_w1d_hmac_sha256_init_raw", [sym("+"), sym("ok"), 16], sym("klen"), sym("hp0")]
                    ]
                ]
            ]
        ]
    ]

# Compute 32-byte HMAC-SHA256 tag from precomputed 64-byte midstate `stp` into `out_obj + 16`, wiping scratch.
# local
def xa_air_rt_w1d_hmac_mac_raw_routine():
    return [[sym("routine"), "rt_w1d_hmac_sha256_mac_raw", [[sym("$x7"), sym("stp"), sym("mp"), sym("mlen"), sym("out_obj")]], sym("val"), [
        sym("let*"),
        [
            [sym("scratch"), sym("ptr"), [sym("alloca"), 160]],
            [sym("mblk"), sym("ptr"), [sym("ptr+"), sym("scratch"), 32]],
            [sym("sptr"), sym("ptr"), [sym("i64->ptr"), sym("stp")]],
            [sym("$x2"), sym("shani"), [sym("call"), "rt_w1d_sha256_hw_flag"], sym("pos"), 0]
        ],
        [
            sym("vstore"),
            [sym("vec"), sym("i8"), 16],
            sym("scratch"),
            0,
            [sym("vload"), [sym("vec"), sym("i8"), 16], sym("sptr"), 0]
        ],
        [
            sym("vstore"),
            [sym("vec"), sym("i8"), 16],
            sym("scratch"),
            16,
            [sym("vload"), [sym("vec"), sym("i8"), 16], sym("sptr"), 16]
        ],
        [
            sym("if"),
            [sym(">="), sym("mlen"), 64],
            [
                sym("$x9"),
                [sym("nblks"), [sym("shr"), sym("mlen"), 6]],
                [
                    sym("$x12"),
                    sym("shani"),
                    [sym("call-void"), "rt_sha256_blocks_shani", sym("scratch"), sym("mp"), sym("nblks")],
                    [sym("call-void"), "rt_w1d_sha256_blocks_scalar", sym("scratch"), sym("mp"), sym("nblks")]
                ],
                [sym("set!"), sym("pos"), [sym("shl"), sym("nblks"), 6]]
            ]
        ],
        [
            sym("let"),
            [
                [sym("rem"), sym("i64"), [sym("-"), sym("mlen"), sym("pos")]],
                [sym("mptr"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("mp"), sym("pos")]]]
            ],
            [
                sym("if"),
                [sym(">="), sym("rem"), 56],
                [
                    sym("progn"),
                    [
                        sym("$x3"),
                        sym("mblk"),
                        0,
                        [sym("load"), sym("i64"), sym("mptr"), 0],
                        8,
                        [sym("load"), sym("i64"), sym("mptr"), 8],
                        16,
                        [sym("load"), sym("i64"), sym("mptr"), 16],
                        24,
                        [sym("load"), sym("i64"), sym("mptr"), 24],
                        32,
                        [sym("load"), sym("i64"), sym("mptr"), 32],
                        40,
                        [sym("load"), sym("i64"), sym("mptr"), 40],
                        48,
                        [sym("load"), sym("i64"), sym("mptr"), 48],
                        56,
                        0
                    ],
                    [
                        sym("$x9"),
                        [sym("i"), 56],
                        [
                            sym("while"),
                            [sym("<"), sym("i"), sym("rem")],
                            [sym("store"), sym("i8"), sym("mblk"), sym("i"), [sym("load"), sym("i8"), sym("mptr"), sym("i")]],
                            [sym("$x23"), sym("i"), 1]
                        ]
                    ],
                    [sym("$x4"), sym("mblk"), sym("rem"), 128],
                    [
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
                        [sym("bswap64"), [sym("shl"), [sym("+"), 64, sym("mlen")], 3]]
                    ],
                    [
                        sym("$x12"),
                        sym("shani"),
                        [
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                            2
                        ],
                        [
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                            2
                        ]
                    ]
                ],
                [
                    sym("$x9"),
                    [sym("i"), 0],
                    [
                        sym("while"),
                        [sym("<="), [sym("+"), sym("i"), 8], sym("rem")],
                        [sym("store"), sym("i64"), sym("mblk"), sym("i"), [sym("load"), sym("i64"), sym("mptr"), sym("i")]],
                        [sym("$x23"), sym("i"), 8]
                    ],
                    [
                        sym("$x9"),
                        [sym("z"), sym("i")],
                        [
                            sym("while"),
                            [sym("<"), sym("z"), 56],
                            [sym("store"), sym("i64"), sym("mblk"), sym("z"), 0],
                            [sym("$x23"), sym("z"), 8]
                        ]
                    ],
                    [
                        sym("while"),
                        [sym("<"), sym("i"), sym("rem")],
                        [sym("store"), sym("i8"), sym("mblk"), sym("i"), [sym("load"), sym("i8"), sym("mptr"), sym("i")]],
                        [sym("$x23"), sym("i"), 1]
                    ],
                    [sym("$x4"), sym("mblk"), sym("rem"), 128],
                    [
                        sym("store"),
                        sym("i64"),
                        sym("mblk"),
                        56,
                        [sym("bswap64"), [sym("shl"), [sym("+"), 64, sym("mlen")], 3]]
                    ],
                    [
                        sym("$x12"),
                        sym("shani"),
                        [
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                            1
                        ],
                        [
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                            1
                        ]
                    ]
                ]
            ]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            32,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 0]]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            36,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 4]]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            40,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 8]]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            44,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 12]]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            48,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 16]]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            52,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 20]]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            56,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 24]]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("scratch"),
            60,
            [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 28]]
        ],
        [
            sym("let"),
            [[sym("hcp"), sym("ptr"), [sym("i64->ptr"), [sym("val->i64"), [sym("data"), "rt_d_hmac_consts"]]]]],
            [
                sym("vstore"),
                [sym("vec"), sym("i8"), 16],
                sym("scratch"),
                64,
                [sym("vload"), [sym("vec"), sym("i8"), 16], sym("hcp"), 32]
            ],
            [
                sym("vstore"),
                [sym("vec"), sym("i8"), 16],
                sym("scratch"),
                80,
                [sym("vload"), [sym("vec"), sym("i8"), 16], sym("hcp"), 48]
            ]
        ],
        [
            sym("vstore"),
            [sym("vec"), sym("i8"), 16],
            sym("scratch"),
            0,
            [sym("vload"), [sym("vec"), sym("i8"), 16], sym("sptr"), 32]
        ],
        [
            sym("vstore"),
            [sym("vec"), sym("i8"), 16],
            sym("scratch"),
            16,
            [sym("vload"), [sym("vec"), sym("i8"), 16], sym("sptr"), 48]
        ],
        [
            sym("$x12"),
            sym("shani"),
            [
                sym("call-void"),
                "rt_sha256_blocks_shani",
                sym("scratch"),
                [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                1
            ],
            [
                sym("call-void"),
                "rt_w1d_sha256_blocks_scalar",
                sym("scratch"),
                [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                1
            ]
        ],
        [
            sym("let"),
            [[sym("op"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16]]]],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                0,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 0]]
            ],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                4,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 4]]
            ],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                8,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 8]]
            ],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                12,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 12]]
            ],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                16,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 16]]
            ],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                20,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 20]]
            ],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                24,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 24]]
            ],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                28,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 28]]
            ]
        ],
        [
            sym("$x9"),
            [sym("base"), [sym("ptr->i64"), sym("scratch")], sym("wi"), 0],
            [
                sym("while"),
                [sym("<"), sym("wi"), 160],
                [sym("store-rel"), sym("i64"), [sym("i64->ptr"), [sym("+"), sym("base"), sym("wi")]], 0, 0],
                [sym("$x23"), sym("wi"), 8]
            ]
        ],
        [sym("fence")],
        [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2]]]
    ]]]

# Frameless tailcall entrypoint `bytes-hmac-sha256-mac(state64, msg) -> str(32)` plus error and GC-safe slow helpers.
# local
def xa_air_rt_w1d_hmac_mac_builtin():
    return [
        [
            sym("routine"),
            "rt_w1d_hmac_sha256_bad_st",
            None,
            sym("->"),
            [sym("val")],
            [sym("attrs"), sym("noguard"), sym("noreturn")],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hmac_sha256_bad_st"]],
            [sym("ret"), [None]]
        ],
        [
            sym("routine"),
            "rt_w1d_hmac_sha256_mac_slow",
            [[sym("state64"), sym("val")], [sym("msg"), sym("val")]],
            sym("val"),
            [
                sym("if"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                [
                    sym("call-void"),
                    "rt_w1d_sb_charge",
                    [sym("+"), 2, [sym("shr"), [sym("$x6"), [sym("-"), [sym("val->i64"), sym("msg")], 2], 8], 6]]
                ]
            ],
            [
                sym("let*"),
                [
                    [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 32]],
                    [
                        sym("$x2"),
                        sym("os"),
                        [sym("-"), [sym("val->i64"), sym("state64")], 2],
                        sym("om"),
                        [sym("-"), [sym("val->i64"), sym("msg")], 2],
                        sym("mlen"),
                        [sym("$x6"), sym("om"), 8],
                        sym("oo"),
                        [sym("-"), [sym("val->i64"), sym("out")], 2]
                    ]
                ],
                [
                    sym("tailcall"),
                    "rt_w1d_hmac_sha256_mac_raw",
                    [sym("+"), sym("os"), 16],
                    [sym("+"), sym("om"), 16],
                    sym("mlen"),
                    sym("oo")
                ]
            ]
        ],
        [
            sym("routine"),
            "rt_b_bytes_hmac_sha256_mac",
            [[sym("state64"), sym("val")], [sym("msg"), sym("val")]],
            sym("val"),
            [
                sym("$x9"),
                [sym("ws"), [sym("val->i64"), sym("state64")], sym("wm"), [sym("val->i64"), sym("msg")]],
                [
                    sym("$x16"),
                    [sym("or"), [sym("!="), [sym("and"), sym("ws"), 7], 2], [sym("!="), [sym("and"), sym("wm"), 7], 2]],
                    "rt_w1d_err_not_str_val"
                ],
                [
                    sym("$x9"),
                    [sym("os0"), [sym("-"), sym("ws"), 2], sym("om0"), [sym("-"), sym("wm"), 2]],
                    [sym("$x16"), [sym("!="), [sym("$x6"), sym("os0"), 8], 64], "rt_w1d_hmac_sha256_bad_st"],
                    [
                        sym("$x8"),
                        [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 56]],
                        [
                            sym("$x16"),
                            [
                                sym("or"),
                                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                                [sym("u<"), sym("nxt"), sym("hp0")],
                                [sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_hmac_sha256_mac_slow",
                            sym("state64"),
                            sym("msg")
                        ],
                        [sym("hp-set"), sym("nxt")],
                        [
                            sym("let"),
                            [
                                [sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]],
                                [sym("mlen0"), sym("i64"), [sym("$x6"), sym("om0"), 8]]
                            ],
                            [sym("$x3"), sym("op"), 0, 14352, 8, 32, 48, 0],
                            [
                                sym("tailcall"),
                                "rt_w1d_hmac_sha256_mac_raw",
                                [sym("+"), sym("os0"), 16],
                                [sym("+"), sym("om0"), 16],
                                sym("mlen0"),
                                sym("hp0")
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ]

# Compress `nblks` 64-byte blocks starting from SHA-256 IV into raw 32-byte midstate `out_obj + 16`.
# local
def xa_air_rt_w1d_sha256_midstate_routines():
    return [
        [
            sym("routine"),
            "rt_w1d_sha256_mid_bad_blk",
            None,
            sym("->"),
            [sym("val")],
            [sym("attrs"), sym("noguard"), sym("noreturn")],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sha256_mid_bad_blk"]],
            [sym("ret"), [None]]
        ],
        [
            sym("routine"),
            "rt_w1d_sha256_midstate_raw",
            [[sym("$x7"), sym("bp"), sym("nblks"), sym("out_obj")]],
            sym("val"),
            [
                sym("let*"),
                [
                    [sym("h0p"), sym("ptr"), [sym("i64->ptr"), [sym("val->i64"), [sym("data"), "rt_d_sha_h0"]]]],
                    [sym("op"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16]]],
                    [sym("shani"), sym("i64"), [sym("call"), "rt_w1d_sha256_hw_flag"]]
                ],
                [
                    sym("vstore"),
                    [sym("vec"), sym("i8"), 16],
                    sym("op"),
                    0,
                    [sym("vload"), [sym("vec"), sym("i8"), 16], sym("h0p"), 0]
                ],
                [
                    sym("vstore"),
                    [sym("vec"), sym("i8"), 16],
                    sym("op"),
                    16,
                    [sym("vload"), [sym("vec"), sym("i8"), 16], sym("h0p"), 16]
                ],
                [
                    sym("$x12"),
                    sym("shani"),
                    [sym("call-void"), "rt_sha256_blocks_shani", sym("op"), sym("bp"), sym("nblks")],
                    [sym("call-void"), "rt_w1d_sha256_blocks_scalar", sym("op"), sym("bp"), sym("nblks")]
                ],
                [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2]]]
            ]
        ],
        [
            sym("routine"),
            "rt_w1d_sha256_midstate_slow",
            [[sym("blk"), sym("val")]],
            sym("val"),
            [
                sym("if"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                [
                    sym("call-void"),
                    "rt_w1d_sb_charge",
                    [sym("shr"), [sym("$x6"), [sym("-"), [sym("val->i64"), sym("blk")], 2], 8], 6]
                ]
            ],
            [
                sym("let*"),
                [
                    [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 32]],
                    [
                        sym("$x2"),
                        sym("ob"),
                        [sym("-"), [sym("val->i64"), sym("blk")], 2],
                        sym("nblks"),
                        [sym("shr"), [sym("$x6"), sym("ob"), 8], 6],
                        sym("oo"),
                        [sym("-"), [sym("val->i64"), sym("out")], 2]
                    ]
                ],
                [sym("tailcall"), "rt_w1d_sha256_midstate_raw", [sym("+"), sym("ob"), 16], sym("nblks"), sym("oo")]
            ]
        ],
        [
            sym("routine"),
            "rt_b_bytes_sha256_midstate",
            [[sym("blk"), sym("val")]],
            sym("val"),
            [
                sym("$x9"),
                [sym("wb"), [sym("val->i64"), sym("blk")]],
                [sym("$x16"), [sym("!="), [sym("and"), sym("wb"), 7], 2], "rt_w1d_err_not_str_val"],
                [
                    sym("$x8"),
                    [sym("ob"), [sym("-"), sym("wb"), 2], sym("blen"), [sym("$x6"), sym("ob"), 8]],
                    [
                        sym("$x16"),
                        [sym("or"), [sym("<="), sym("blen"), 0], [sym("!="), [sym("and"), sym("blen"), 63], 0]],
                        "rt_w1d_sha256_mid_bad_blk"
                    ],
                    [
                        sym("$x8"),
                        [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 56]],
                        [
                            sym("$x16"),
                            [
                                sym("or"),
                                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                                [sym("u<"), sym("nxt"), sym("hp0")],
                                [sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_sha256_midstate_slow",
                            sym("blk")
                        ],
                        [sym("hp-set"), sym("nxt")],
                        [
                            sym("let"),
                            [[sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]]],
                            [sym("$x3"), sym("op"), 0, 14352, 8, 32, 48, 0],
                            [
                                sym("tailcall"),
                                "rt_w1d_sha256_midstate_raw",
                                [sym("+"), sym("ob"), 16],
                                [sym("shr"), sym("blen"), 6],
                                sym("hp0")
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ]

# Finalize SHA-256 from precomputed 32-byte midstate over `hdr || span[mp_i64..mp_i64+mlen)` with total byte length
# `pfx + len(hdr) + mlen`, writing `out_len` (`1..32`) bytes into `out_obj + 16` and scrubbing stack scratch.
# local
def xa_air_rt_w1d_sha256_from_mid_raw_routine():
    return [[sym("routine"), "rt_w1d_sha256_from_mid_raw", [[sym("$x7"), sym("st_p"), sym("hdr_obj"), sym("mp_i64"), sym("mlen"), sym("pfx"), sym("out_obj")]], sym("val"), [sym("let*"), [
        [sym("scratch"), sym("ptr"), [sym("alloca"), 160]],
        [sym("mblk"), sym("ptr"), [sym("ptr+"), sym("scratch"), 32]],
        [sym("sptr"), sym("ptr"), [sym("i64->ptr"), sym("st_p")]],
        [sym("hp"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("hdr_obj"), 16]]],
        [sym("hlen"), sym("i64"), [sym("$x6"), sym("hdr_obj"), 8]],
        [sym("mp"), sym("ptr"), [sym("i64->ptr"), sym("mp_i64")]],
        [
            sym("$x2"),
            sym("olen"),
            [sym("$x6"), sym("out_obj"), 8],
            sym("tot_tail"),
            [sym("+"), sym("hlen"), sym("mlen")],
            sym("tot_bits_be"),
            [sym("bswap64"), [sym("shl"), [sym("+"), sym("pfx"), sym("tot_tail")], 3]],
            sym("shani"),
            [sym("call"), "rt_w1d_sha256_hw_flag"],
            sym("wipe_n"),
            96
        ]
    ], [
        sym("$x3"),
        sym("scratch"),
        0,
        [sym("load"), sym("i64"), sym("sptr"), 0],
        8,
        [sym("load"), sym("i64"), sym("sptr"), 8],
        16,
        [sym("load"), sym("i64"), sym("sptr"), 16],
        24,
        [sym("load"), sym("i64"), sym("sptr"), 24]
    ], [
        sym("if"),
        [sym("<"), sym("tot_tail"), 56],
        [
            sym("progn"),
            [sym("$x3"), sym("mblk"), 0, 0, 8, 0, 16, 0, 24, 0, 32, 0, 40, 0, 48, 0],
            [
                sym("$x9"),
                [sym("i"), 0],
                [
                    sym("while"),
                    [sym("<="), [sym("+"), sym("i"), 8], sym("hlen")],
                    [sym("store"), sym("i64"), sym("mblk"), sym("i"), [sym("load"), sym("i64"), sym("hp"), sym("i")]],
                    [sym("$x23"), sym("i"), 8]
                ],
                [
                    sym("while"),
                    [sym("<"), sym("i"), sym("hlen")],
                    [sym("store"), sym("i8"), sym("mblk"), sym("i"), [sym("load"), sym("i8"), sym("hp"), sym("i")]],
                    [sym("$x23"), sym("i"), 1]
                ]
            ],
            [
                sym("let"),
                [[sym("j"), sym("i64"), 0], [sym("dst"), sym("ptr"), [sym("ptr+"), sym("mblk"), sym("hlen")]]],
                [
                    sym("while"),
                    [sym("<="), [sym("+"), sym("j"), 8], sym("mlen")],
                    [sym("store"), sym("i64"), sym("dst"), sym("j"), [sym("load"), sym("i64"), sym("mp"), sym("j")]],
                    [sym("$x23"), sym("j"), 8]
                ],
                [
                    sym("while"),
                    [sym("<"), sym("j"), sym("mlen")],
                    [sym("store"), sym("i8"), sym("dst"), sym("j"), [sym("load"), sym("i8"), sym("mp"), sym("j")]],
                    [sym("$x23"), sym("j"), 1]
                ]
            ],
            [sym("$x4"), sym("mblk"), sym("tot_tail"), 128],
            [sym("store"), sym("i64"), sym("mblk"), 56, sym("tot_bits_be")],
            [
                sym("$x12"),
                sym("shani"),
                [
                    sym("call-void"),
                    "rt_sha256_blocks_shani",
                    sym("scratch"),
                    [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                    1
                ],
                [
                    sym("call-void"),
                    "rt_w1d_sha256_blocks_scalar",
                    sym("scratch"),
                    [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                    1
                ]
            ]
        ],
        [
            sym("$x9"),
            [sym("fill"), 0, sym("hpos"), 0, sym("mpos"), 0],
            [sym("set!"), sym("wipe_n"), 160],
            [
                sym("if"),
                [sym(">="), sym("hlen"), 64],
                [
                    sym("$x9"),
                    [sym("nb"), [sym("shr"), sym("hlen"), 6]],
                    [
                        sym("$x12"),
                        sym("shani"),
                        [
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            [sym("+"), sym("hdr_obj"), 16],
                            sym("nb")
                        ],
                        [
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            [sym("+"), sym("hdr_obj"), 16],
                            sym("nb")
                        ]
                    ],
                    [sym("set!"), sym("hpos"), [sym("shl"), sym("nb"), 6]]
                ]
            ],
            [
                sym("let"),
                [
                    [sym("hrem"), sym("i64"), [sym("-"), sym("hlen"), sym("hpos")]],
                    [sym("hsrc"), sym("ptr"), [sym("ptr+"), sym("hp"), sym("hpos")]],
                    [sym("hi"), sym("i64"), 0]
                ],
                [
                    sym("while"),
                    [sym("<"), sym("hi"), sym("hrem")],
                    [sym("store"), sym("i8"), sym("mblk"), sym("hi"), [sym("load"), sym("i8"), sym("hsrc"), sym("hi")]],
                    [sym("$x23"), sym("hi"), 1]
                ],
                [sym("set!"), sym("fill"), sym("hrem")]
            ],
            [
                sym("if"),
                [sym(">"), sym("fill"), 0],
                [
                    sym("$x9"),
                    [sym("need"), [sym("-"), 64, sym("fill")]],
                    [
                        sym("if"),
                        [sym(">="), sym("mlen"), sym("need")],
                        [
                            sym("let"),
                            [[sym("k"), sym("i64"), 0], [sym("dst"), sym("ptr"), [sym("ptr+"), sym("mblk"), sym("fill")]]],
                            [
                                sym("while"),
                                [sym("<"), sym("k"), sym("need")],
                                [sym("store"), sym("i8"), sym("dst"), sym("k"), [sym("load"), sym("i8"), sym("mp"), sym("k")]],
                                [sym("$x23"), sym("k"), 1]
                            ],
                            [
                                sym("$x12"),
                                sym("shani"),
                                [
                                    sym("call-void"),
                                    "rt_sha256_blocks_shani",
                                    sym("scratch"),
                                    [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                                    1
                                ],
                                [
                                    sym("call-void"),
                                    "rt_w1d_sha256_blocks_scalar",
                                    sym("scratch"),
                                    [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                                    1
                                ]
                            ],
                            [sym("$x10"), sym("fill"), 0, sym("mpos"), sym("need")]
                        ],
                        [
                            sym("let"),
                            [[sym("k"), sym("i64"), 0], [sym("dst"), sym("ptr"), [sym("ptr+"), sym("mblk"), sym("fill")]]],
                            [
                                sym("while"),
                                [sym("<"), sym("k"), sym("mlen")],
                                [sym("store"), sym("i8"), sym("dst"), sym("k"), [sym("load"), sym("i8"), sym("mp"), sym("k")]],
                                [sym("$x23"), sym("k"), 1]
                            ],
                            [sym("$x23"), sym("fill"), sym("mlen")],
                            [sym("set!"), sym("mpos"), sym("mlen")]
                        ]
                    ]
                ]
            ],
            [
                sym("if"),
                [sym(">="), [sym("-"), sym("mlen"), sym("mpos")], 64],
                [
                    sym("$x9"),
                    [sym("nb"), [sym("shr"), [sym("-"), sym("mlen"), sym("mpos")], 6]],
                    [
                        sym("$x12"),
                        sym("shani"),
                        [
                            sym("call-void"),
                            "rt_sha256_blocks_shani",
                            sym("scratch"),
                            [sym("+"), sym("mp_i64"), sym("mpos")],
                            sym("nb")
                        ],
                        [
                            sym("call-void"),
                            "rt_w1d_sha256_blocks_scalar",
                            sym("scratch"),
                            [sym("+"), sym("mp_i64"), sym("mpos")],
                            sym("nb")
                        ]
                    ],
                    [sym("$x23"), sym("mpos"), [sym("shl"), sym("nb"), 6]]
                ]
            ],
            [
                sym("let"),
                [
                    [sym("mrem"), sym("i64"), [sym("-"), sym("mlen"), sym("mpos")]],
                    [sym("msrc"), sym("ptr"), [sym("ptr+"), sym("mp"), sym("mpos")]],
                    [sym("mi"), sym("i64"), 0]
                ],
                [
                    sym("while"),
                    [sym("<"), sym("mi"), sym("mrem")],
                    [
                        sym("store"),
                        sym("i8"),
                        sym("mblk"),
                        [sym("+"), sym("fill"), sym("mi")],
                        [sym("load"), sym("i8"), sym("msrc"), sym("mi")]
                    ],
                    [sym("$x23"), sym("mi"), 1]
                ],
                [sym("$x23"), sym("fill"), sym("mrem")]
            ],
            [sym("$x4"), sym("mblk"), sym("fill"), 128],
            [
                sym("$x9"),
                [sym("zi"), [sym("+"), sym("fill"), 1]],
                [
                    sym("if"),
                    [sym(">="), sym("fill"), 56],
                    [
                        sym("progn"),
                        [
                            sym("while"),
                            [sym("<"), sym("zi"), 120],
                            [sym("$x4"), sym("mblk"), sym("zi"), 0],
                            [sym("$x23"), sym("zi"), 1]
                        ],
                        [sym("store"), sym("i64"), sym("mblk"), 120, sym("tot_bits_be")],
                        [
                            sym("$x12"),
                            sym("shani"),
                            [
                                sym("call-void"),
                                "rt_sha256_blocks_shani",
                                sym("scratch"),
                                [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                                2
                            ],
                            [
                                sym("call-void"),
                                "rt_w1d_sha256_blocks_scalar",
                                sym("scratch"),
                                [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                                2
                            ]
                        ]
                    ],
                    [
                        sym("progn"),
                        [
                            sym("while"),
                            [sym("<"), sym("zi"), 56],
                            [sym("$x4"), sym("mblk"), sym("zi"), 0],
                            [sym("$x23"), sym("zi"), 1]
                        ],
                        [sym("store"), sym("i64"), sym("mblk"), 56, sym("tot_bits_be")],
                        [
                            sym("$x12"),
                            sym("shani"),
                            [
                                sym("call-void"),
                                "rt_sha256_blocks_shani",
                                sym("scratch"),
                                [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                                1
                            ],
                            [
                                sym("call-void"),
                                "rt_w1d_sha256_blocks_scalar",
                                sym("scratch"),
                                [sym("+"), [sym("ptr->i64"), sym("scratch")], 32],
                                1
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ], [
        sym("let"),
        [
            [sym("op"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16]]],
            [sym("wi"), sym("i64"), 0]
        ],
        [
            sym("while"),
            [sym("<="), [sym("+"), sym("wi"), 4], sym("olen")],
            [
                sym("store"),
                sym("i32"),
                sym("op"),
                sym("wi"),
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), sym("wi")]]
            ],
            [sym("$x23"), sym("wi"), 4]
        ],
        [
            sym("$x11"),
            [sym("<"), sym("wi"), sym("olen")],
            [
                sym("store"),
                sym("i32"),
                sym("mblk"),
                0,
                [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), sym("wi")]]
            ],
            [
                sym("$x9"),
                [sym("bi"), 0, sym("rem"), [sym("-"), sym("olen"), sym("wi")]],
                [
                    sym("while"),
                    [sym("<"), sym("bi"), sym("rem")],
                    [
                        sym("store"),
                        sym("i8"),
                        sym("op"),
                        [sym("+"), sym("wi"), sym("bi")],
                        [sym("load"), sym("i8"), sym("mblk"), sym("bi")]
                    ],
                    [sym("$x23"), sym("bi"), 1]
                ]
            ]
        ]
    ], [
        sym("$x9"),
        [sym("base"), [sym("ptr->i64"), sym("scratch")], sym("zi"), 0],
        [
            sym("while"),
            [sym("<"), sym("zi"), sym("wipe_n")],
            [sym("store-rel"), sym("i64"), [sym("i64->ptr"), [sym("+"), sym("base"), sym("zi")]], 0, 0],
            [sym("$x23"), sym("zi"), 8]
        ]
    ], [sym("fence")], [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2]]]]]]

# Frameless tailcall entrypoint `bytes-sha256-from-midstate(st32, hdr, msg, prefix_bytes, out_len)` plus slow/error helpers.
# local
def xa_air_rt_w1d_sha256_from_mid_builtin():
    return [
        [
            sym("routine"),
            "rt_w1d_sha256_mid_bad_arg",
            None,
            sym("->"),
            [sym("val")],
            [sym("attrs"), sym("noguard"), sym("noreturn")],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sha256_mid_bad_arg"]],
            [sym("ret"), [None]]
        ],
        [
            sym("routine"),
            "rt_w1d_sha256_from_mid_slow",
            [
                [sym("st32"), sym("val")],
                [sym("hdr"), sym("val")],
                [sym("msg"), sym("val")],
                [sym("pfx_v"), sym("val")],
                [sym("olen_v"), sym("val")]
            ],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("pfx"),
                    [sym("sar"), [sym("val->i64"), sym("pfx_v")], 3],
                    sym("olen"),
                    [sym("sar"), [sym("val->i64"), sym("olen_v")], 3]
                ],
                [
                    sym("if"),
                    [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                    [
                        sym("$x9"),
                        [
                            sym("hl"),
                            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("hdr")], 2], 8],
                            sym("ml"),
                            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("msg")], 2], 8]
                        ],
                        [
                            sym("call-void"),
                            "rt_w1d_sb_charge",
                            [sym("+"), 1, [sym("shr"), [sym("+"), [sym("+"), sym("hl"), sym("ml")], 8], 6]]
                        ]
                    ]
                ],
                [
                    sym("let*"),
                    [
                        [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", sym("olen")]],
                        [
                            sym("$x2"),
                            sym("os"),
                            [sym("-"), [sym("val->i64"), sym("st32")], 2],
                            sym("oh"),
                            [sym("-"), [sym("val->i64"), sym("hdr")], 2],
                            sym("om"),
                            [sym("-"), [sym("val->i64"), sym("msg")], 2],
                            sym("ml"),
                            [sym("$x6"), sym("om"), 8],
                            sym("oo"),
                            [sym("-"), [sym("val->i64"), sym("out")], 2]
                        ]
                    ],
                    [
                        sym("tailcall"),
                        "rt_w1d_sha256_from_mid_raw",
                        [sym("+"), sym("os"), 16],
                        sym("oh"),
                        [sym("+"), sym("om"), 16],
                        sym("ml"),
                        sym("pfx"),
                        sym("oo")
                    ]
                ]
            ]
        ],
        [
            sym("routine"),
            "rt_b_bytes_sha256_from_midstate",
            [
                [sym("st32"), sym("val")],
                [sym("hdr"), sym("val")],
                [sym("msg"), sym("val")],
                [sym("pfx_v"), sym("val")],
                [sym("olen_v"), sym("val")]
            ],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("ws"),
                    [sym("val->i64"), sym("st32")],
                    sym("wh"),
                    [sym("val->i64"), sym("hdr")],
                    sym("wm"),
                    [sym("val->i64"), sym("msg")],
                    sym("wp"),
                    [sym("val->i64"), sym("pfx_v")],
                    sym("wo"),
                    [sym("val->i64"), sym("olen_v")]
                ],
                [
                    sym("$x16"),
                    [
                        sym("or"),
                        [sym("!="), [sym("and"), sym("ws"), 7], 2],
                        [sym("!="), [sym("and"), sym("wh"), 7], 2],
                        [sym("!="), [sym("and"), sym("wm"), 7], 2]
                    ],
                    "rt_w1d_err_not_str_val"
                ],
                [
                    sym("$x16"),
                    [sym("or"), [sym("!="), [sym("and"), sym("wp"), 7], 0], [sym("!="), [sym("and"), sym("wo"), 7], 0]],
                    "rt_w1d_err_not_num_val"
                ],
                [
                    sym("$x8"),
                    [
                        sym("os0"),
                        [sym("-"), sym("ws"), 2],
                        sym("oh0"),
                        [sym("-"), sym("wh"), 2],
                        sym("om0"),
                        [sym("-"), sym("wm"), 2],
                        sym("pfx"),
                        [sym("sar"), sym("wp"), 3],
                        sym("olen"),
                        [sym("sar"), sym("wo"), 3],
                        sym("hlen"),
                        [sym("$x6"), sym("oh0"), 8],
                        sym("mlen"),
                        [sym("$x6"), sym("om0"), 8]
                    ],
                    [
                        sym("$x16"),
                        [
                            sym("or"),
                            [sym("!="), [sym("$x6"), sym("os0"), 8], 32],
                            [sym("<"), sym("pfx"), 0],
                            [sym("!="), [sym("and"), sym("pfx"), 63], 0],
                            [sym(">"), sym("pfx"), 72057594037927936],
                            [sym("<"), sym("olen"), 1],
                            [sym(">"), sym("olen"), 32],
                            [sym(">"), [sym("+"), sym("hlen"), sym("mlen")], 536870912]
                        ],
                        "rt_w1d_sha256_mid_bad_arg"
                    ],
                    [
                        sym("$x8"),
                        [
                            sym("totb"),
                            [sym("and"), [sym("+"), sym("olen"), 24], -8],
                            sym("hp0"),
                            [sym("hp-get")],
                            sym("lim"),
                            [sym("hl-get")],
                            sym("nxt"),
                            [sym("+"), sym("hp0"), sym("totb")]
                        ],
                        [
                            sym("$x16"),
                            [
                                sym("or"),
                                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                                [sym("u<"), sym("nxt"), sym("hp0")],
                                [sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_sha256_from_mid_slow",
                            sym("st32"),
                            sym("hdr"),
                            sym("msg"),
                            sym("pfx_v"),
                            sym("olen_v")
                        ],
                        [sym("hp-set"), sym("nxt")],
                        [
                            sym("let"),
                            [[sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]]],
                            [sym("$x3"), sym("op"), 0, [sym("or"), [sym("shl"), sym("totb"), 8], 16], 8, sym("olen")],
                            [sym("store"), sym("i64"), [sym("i64->ptr"), sym("nxt")], -8, 0],
                            [
                                sym("tailcall"),
                                "rt_w1d_sha256_from_mid_raw",
                                [sym("+"), sym("os0"), 16],
                                sym("oh0"),
                                [sym("+"), sym("om0"), 16],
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

# Frameless tailcall entrypoint `bytes-sha256-slice(hdr, data, off, slen) -> str(32)` computing zero-copy
# SHA-256(hdr || data[off..off+slen)) via the shared SHA-NI / scalar streaming core.
# local
def xa_air_rt_w1d_sha256_slice_builtin():
    return [
        [
            sym("routine"),
            "rt_w1d_sha256_slice_bad_arg",
            None,
            sym("->"),
            [sym("val")],
            [sym("attrs"), sym("noguard"), sym("noreturn")],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sha256_slice_bad_arg"]],
            [sym("ret"), [None]]
        ],
        [
            sym("routine"),
            "rt_w1d_sha256_slice_slow",
            [
                [sym("hdr"), sym("val")],
                [sym("data"), sym("val")],
                [sym("off_v"), sym("val")],
                [sym("slen_v"), sym("val")]
            ],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("off"),
                    [sym("sar"), [sym("val->i64"), sym("off_v")], 3],
                    sym("slen"),
                    [sym("sar"), [sym("val->i64"), sym("slen_v")], 3]
                ],
                [
                    sym("if"),
                    [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                    [
                        sym("$x9"),
                        [sym("hl"), [sym("$x6"), [sym("-"), [sym("val->i64"), sym("hdr")], 2], 8]],
                        [
                            sym("call-void"),
                            "rt_w1d_sb_charge",
                            [sym("+"), 1, [sym("shr"), [sym("+"), [sym("+"), sym("hl"), sym("slen")], 8], 6]]
                        ]
                    ]
                ],
                [
                    sym("let*"),
                    [
                        [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 32]],
                        [
                            sym("$x2"),
                            sym("oh"),
                            [sym("-"), [sym("val->i64"), sym("hdr")], 2],
                            sym("od"),
                            [sym("-"), [sym("val->i64"), sym("data")], 2],
                            sym("oo"),
                            [sym("-"), [sym("val->i64"), sym("out")], 2]
                        ]
                    ],
                    [
                        sym("tailcall"),
                        "rt_w1d_sha256_from_mid_raw",
                        [sym("val->i64"), [sym("data"), "rt_d_sha_h0"]],
                        sym("oh"),
                        [sym("+"), [sym("+"), sym("od"), 16], sym("off")],
                        sym("slen"),
                        0,
                        sym("oo")
                    ]
                ]
            ]
        ],
        [
            sym("routine"),
            "rt_b_bytes_sha256_slice",
            [
                [sym("hdr"), sym("val")],
                [sym("data"), sym("val")],
                [sym("off_v"), sym("val")],
                [sym("slen_v"), sym("val")]
            ],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("wh"),
                    [sym("val->i64"), sym("hdr")],
                    sym("wd"),
                    [sym("val->i64"), sym("data")],
                    sym("wo"),
                    [sym("val->i64"), sym("off_v")],
                    sym("wl"),
                    [sym("val->i64"), sym("slen_v")]
                ],
                [
                    sym("$x16"),
                    [sym("or"), [sym("!="), [sym("and"), sym("wh"), 7], 2], [sym("!="), [sym("and"), sym("wd"), 7], 2]],
                    "rt_w1d_err_not_str_val"
                ],
                [
                    sym("$x16"),
                    [sym("or"), [sym("!="), [sym("and"), sym("wo"), 7], 0], [sym("!="), [sym("and"), sym("wl"), 7], 0]],
                    "rt_w1d_err_not_num_val"
                ],
                [
                    sym("$x8"),
                    [
                        sym("oh0"),
                        [sym("-"), sym("wh"), 2],
                        sym("od0"),
                        [sym("-"), sym("wd"), 2],
                        sym("off"),
                        [sym("sar"), sym("wo"), 3],
                        sym("slen"),
                        [sym("sar"), sym("wl"), 3],
                        sym("hlen"),
                        [sym("$x6"), sym("oh0"), 8],
                        sym("dlen"),
                        [sym("$x6"), sym("od0"), 8]
                    ],
                    [
                        sym("$x16"),
                        [
                            sym("or"),
                            [sym("<"), sym("off"), 0],
                            [sym("<"), sym("slen"), 0],
                            [sym(">"), sym("off"), sym("dlen")],
                            [sym(">"), sym("slen"), [sym("-"), sym("dlen"), sym("off")]],
                            [sym(">"), [sym("+"), sym("hlen"), sym("slen")], 536870912]
                        ],
                        "rt_w1d_sha256_slice_bad_arg"
                    ],
                    [
                        sym("$x8"),
                        [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 56]],
                        [
                            sym("$x16"),
                            [
                                sym("or"),
                                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                                [sym("u<"), sym("nxt"), sym("hp0")],
                                [sym("u>"), sym("nxt"), sym("lim")]
                            ],
                            "rt_w1d_sha256_slice_slow",
                            sym("hdr"),
                            sym("data"),
                            sym("off_v"),
                            sym("slen_v")
                        ],
                        [sym("hp-set"), sym("nxt")],
                        [
                            sym("let"),
                            [[sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]]],
                            [sym("$x3"), sym("op"), 0, 14352, 8, 32, 48, 0],
                            [
                                sym("tailcall"),
                                "rt_w1d_sha256_from_mid_raw",
                                [sym("val->i64"), [sym("data"), "rt_d_sha_h0"]],
                                sym("oh0"),
                                [sym("+"), [sym("+"), sym("od0"), 16], sym("off")],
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

# Sharded MADV_DONTDUMP cache acquisition and rollback helpers for QUIC v1 packet protection SecretSlots.
# Bundle layout in SecretSlot `h`: `aead_key(16/32) || iv(12) || hp_key(16/32)` (44 B suite 1, 76 B suites 2..3).
# local
def xa_air_rt_w1d_sslot_quic_cache():
    return [[
        sym("routine"),
        "rt_w1d_sslot_gcm_abort",
        [[sym("ep"), sym("i64")]],
        sym("->"),
        None,
        [sym("attrs"), sym("noguard")],
        [sym("$x13"), sym("ep"), [sym("ret")]],
        [
            sym("let"),
            [[sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]],
            [sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
            [sym("store-rel"), sym("i64"), sym("e"), 0, 0],
            [sym("store-rel"), sym("i64"), sym("e"), 16, 0],
            [
                sym("$x9"),
                [sym("u"), [sym("-"), [sym("load"), sym("i64"), sym("e"), 32], 1]],
                [sym("store"), sym("i64"), sym("e"), 32, sym("u")],
                [sym("$x13"), sym("u"), [sym("call-void"), "rt_w1d_sslot_ent_zero", sym("e")]]
            ],
            [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
        ]
    ], [sym("routine"), "rt_w1d_sslot_quic_acquire", [
        [sym("$x7"), sym("h"), sym("suite"), sym("fl")],
        [sym("rawbuf"), sym("ptr")],
        [sym("info"), sym("ptr")]
    ], sym("i64"), [sym("$x3"), sym("info"), 0, 0, 8, 0, 16, 0], [sym("$x14"), [sym("<="), sym("h"), 0], -1], [sym("let*"), [
        [
            sym("$x2"),
            sym("kl"),
            [sym("if"), [sym("=="), sym("suite"), 1], 16, 32],
            sym("want"),
            [sym("+"), [sym("+"), sym("kl"), 12], sym("kl")],
            sym("calg"),
            [sym("+"), 30, sym("suite")],
            sym("idx"),
            [sym("and"), sym("h"), 4095],
            sym("gen"),
            [sym("shr"), sym("h"), 12]
        ],
        [sym("hdr"), sym("ptr"), [sym("i64->ptr"), [sym("call"), "rt_w1d_sslot_hdr"]]],
        [
            sym("$x2"),
            sym("tbl"),
            [sym("load-acq"), sym("i64"), sym("hdr"), 8],
            sym("hasc"),
            0,
            sym("x64p"),
            0
        ]
    ], [
        sym("impl"),
        [sym("x86-64"), [sym("progn"), [sym("$x10"), sym("hasc"), 1, sym("x64p"), 1]]],
        [sym("aarch64"), [sym("set!"), sym("hasc"), 1]],
        [sym("portable"), [sym("set!"), sym("hasc"), 0]]
    ], [sym("$x14"), [sym("or"), [sym("<="), sym("gen"), 0], [sym("=="), sym("tbl"), 0]], -1], [sym("let"), [[sym("sp"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("tbl"), [sym("shl"), sym("idx"), 7]]]]], [sym("if"), [
        sym("and"),
        [sym("or"), [sym("=="), sym("suite"), 1], [sym("=="), sym("suite"), 2]],
        [sym("and"), [sym("!="), sym("hasc"), 0], [sym("!="), [sym("and"), sym("fl"), 2], 0]]
    ], [sym("$x8"), [
        sym("c0"),
        [sym("load-acq"), sym("i64"), sym("hdr"), 32],
        sym("ctbl"),
        [sym("$x12"), sym("c0"), sym("c0"), [sym("call"), "rt_w1d_sslot_gcm_table"]]
    ], [
        sym("$x12"),
        sym("ctbl"),
        [
            sym("$x9"),
            [sym("sh"), 0, sym("st_p"), 1, sym("k"), 0],
            [
                sym("impl"),
                [sym("wasm32"), [sym("progn")]],
                [
                    sym("portable"),
                    [
                        sym("$x9"),
                        [sym("b"), [sym("tc-load"), sym("base")]],
                        [
                            sym("set!"),
                            sym("sh"),
                            [sym("and"), [sym("+"), [sym("shr"), sym("b"), 14], [sym("shr"), sym("b"), 18]], 15]
                        ]
                    ],
                    [
                        sym("$x15"),
                        [sym("!="), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0], 0],
                        sym("st_p"),
                        0
                    ]
                ]
            ],
            [
                sym("$x9"),
                [sym("sbase"), [sym("+"), sym("ctbl"), [sym("shl"), sym("sh"), 15]]],
                [
                    sym("while"),
                    [sym("<"), sym("k"), 4],
                    [
                        sym("let*"),
                        [
                            [
                                sym("ep"),
                                sym("i64"),
                                [
                                    sym("+"),
                                    sym("sbase"),
                                    [sym("shl"), [sym("and"), [sym("+"), [sym("+"), sym("h"), sym("calg")], sym("k")], 15], 11]
                                ]
                            ],
                            [sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]
                        ],
                        [
                            sym("if"),
                            [
                                sym("and"),
                                [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 0], sym("h")],
                                [
                                    sym("and"),
                                    [sym("=="), [sym("load"), sym("i64"), sym("e"), 8], sym("calg")],
                                    [
                                        sym("and"),
                                        [sym("=="), [sym("load"), sym("i64"), sym("e"), 24], sym("fl")],
                                        [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 16], 2]
                                    ]
                                ]
                            ],
                            [
                                sym("$x12"),
                                sym("st_p"),
                                [
                                    sym("if"),
                                    [sym("=="), [sym("load"), sym("i64"), sym("sp"), 0], sym("gen")],
                                    [sym("progn"), [sym("$x3"), sym("info"), 0, sym("ep"), 8, 2], [sym("ret"), 1]],
                                    [sym("ret"), -1]
                                ],
                                [
                                    sym("progn"),
                                    [sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
                                    [
                                        sym("if"),
                                        [
                                            sym("and"),
                                            [sym("=="), [sym("load"), sym("i64"), sym("e"), 0], sym("h")],
                                            [sym("and"), [sym("=="), [sym("load"), sym("i64"), sym("e"), 8], sym("calg")], [sym("and"), [sym("=="), [sym("load"), sym("i64"), sym("e"), 24], sym("fl")], [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 16], 2]]]
                                        ],
                                        [
                                            sym("if"),
                                            [sym("=="), [sym("load-acq"), sym("i64"), sym("sp"), 0], sym("gen")],
                                            [sym("progn"), [sym("store"), sym("i64"), sym("e"), 32, [sym("+"), [sym("load"), sym("i64"), sym("e"), 32], 1]], [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")], [sym("$x3"), sym("info"), 0, sym("ep"), 8, 2], [sym("ret"), 1]],
                                            [sym("progn"), [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")], [sym("ret"), -1]]
                                        ]
                                    ],
                                    [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
                                ]
                            ]
                        ]
                    ],
                    [sym("$x23"), sym("k"), 1]
                ],
                [sym("$x14"), [sym("!="), [sym("call"), "rt_w1d_sslot_meta_len", sym("h")], sym("want")], -1],
                [sym("call-void"), "rt_w1d_sslot_mark_shard", sym("sh")],
                [sym("set!"), sym("k"), 0],
                [
                    sym("while"),
                    [sym("<"), sym("k"), 4],
                    [
                        sym("let*"),
                        [
                            [
                                sym("ep"),
                                sym("i64"),
                                [
                                    sym("+"),
                                    sym("sbase"),
                                    [sym("shl"), [sym("and"), [sym("+"), [sym("+"), sym("h"), sym("calg")], sym("k")], 15], 11]
                                ]
                            ],
                            [sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]
                        ],
                        [
                            sym("$x11"),
                            [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 32], 0],
                            [sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
                            [
                                sym("$x13"),
                                [sym("load"), sym("i64"), sym("e"), 32],
                                [
                                    sym("$x9"),
                                    [sym("got"), [sym("call"), "rt_w1d_sslot_read", sym("h"), sym("rawbuf")]],
                                    [
                                        sym("if"),
                                        [
                                            sym("and"),
                                            [sym("=="), sym("got"), sym("want")],
                                            [sym("=="), [sym("load-acq"), sym("i64"), sym("sp"), 0], sym("gen")]
                                        ],
                                        [
                                            sym("progn"),
                                            [sym("$x12"), [sym("load"), sym("i64"), sym("e"), 16], [sym("call-void"), "rt_w1d_sslot_ent_zero", sym("e")]],
                                            [sym("$x3"), sym("e"), 8, sym("calg"), 24, sym("fl"), 32, 1],
                                            [sym("memcpy"), [sym("ptr+"), sym("e"), 40], [sym("ptr+"), sym("rawbuf"), sym("kl")], 12],
                                            [sym("if"), [sym("or"), [sym("=="), sym("suite"), 2], [sym("=="), sym("x64p"), 0]], [sym("memcpy"), [sym("ptr+"), sym("e"), 1600], [sym("ptr+"), sym("rawbuf"), [sym("+"), sym("kl"), 12]], sym("kl")]],
                                            [sym("store-rel"), sym("i64"), sym("e"), 16, 1],
                                            [sym("store-rel"), sym("i64"), sym("e"), 0, sym("h")],
                                            [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")],
                                            [sym("$x3"), sym("info"), 0, sym("ep"), 8, 1, 16, [sym("ptr->i64"), sym("rawbuf")]],
                                            [sym("ret"), 1]
                                        ],
                                        [
                                            sym("progn"),
                                            [sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96],
                                            [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")],
                                            [sym("ret"), -1]
                                        ]
                                    ]
                                ]
                            ],
                            [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
                        ]
                    ],
                    [sym("$x23"), sym("k"), 1]
                ]
            ]
        ]
    ]]], [
        sym("$x9"),
        [sym("bp"), [sym("call"), "rt_w1d_sslot_borrow", sym("h"), sym("want"), sym("rawbuf")]],
        [sym("$x14"), [sym("=="), sym("bp"), 0], -1],
        [sym("store"), sym("i64"), sym("info"), 16, sym("bp")],
        [sym("ret"), 1]
    ]]]]]

# RFC 9001 Section 5 header protection (AES-128/256-ECB & ChaCha20), AEAD slow dispatch, and RFC 9000 App A.3 PN.
# local
def xa_air_rt_w1d_sslot_quic_ops():
    return [
        [
            sym("routine"),
            "rt_w1d_sslot_quic_decode_pn",
            [[sym("$x7"), sym("largest"), sym("trunc_pn"), sym("pn_len")]],
            sym("i64"),
            [
                sym("$x8"),
                [
                    sym("exp_pn"),
                    [sym("+"), sym("largest"), 1],
                    sym("pn_win"),
                    [sym("shl"), 1, [sym("shl"), sym("pn_len"), 3]],
                    sym("pn_hwin"),
                    [sym("shr"), sym("pn_win"), 1],
                    sym("pn_mask"),
                    [sym("-"), sym("pn_win"), 1],
                    sym("lim"),
                    [sym("shl"), 1, 62],
                    sym("cand"),
                    [
                        sym("or"),
                        [sym("and"), sym("exp_pn"), [sym("xor"), sym("pn_mask"), -1]],
                        [sym("and"), sym("trunc_pn"), sym("pn_mask")]
                    ]
                ],
                [
                    sym("$x14"),
                    [
                        sym("and"),
                        [sym("<="), sym("cand"), [sym("-"), sym("exp_pn"), sym("pn_hwin")]],
                        [sym("<"), sym("cand"), [sym("-"), sym("lim"), sym("pn_win")]]
                    ],
                    [sym("+"), sym("cand"), sym("pn_win")]
                ],
                [
                    sym("$x14"),
                    [
                        sym("and"),
                        [sym(">"), sym("cand"), [sym("+"), sym("exp_pn"), sym("pn_hwin")]],
                        [sym(">="), sym("cand"), sym("pn_win")]
                    ],
                    [sym("-"), sym("cand"), sym("pn_win")]
                ],
                [sym("ret"), sym("cand")]
            ]
        ],
        [
            sym("routine"),
            "rt_w1d_sslot_quic_hp",
            [
                [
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
            [sym("attrs"), sym("noguard")],
            [
                sym("if"),
                [sym("or"), [sym("=="), sym("suite"), 1], [sym("=="), sym("suite"), 2]],
                [
                    sym("$x9"),
                    [sym("c5"), 0],
                    [
                        sym("impl"),
                        [sym("x86-64"), [sym("set!"), sym("c5"), 1]],
                        [sym("aarch64"), [sym("set!"), sym("c5"), 1]],
                        [sym("portable"), [sym("set!"), sym("c5"), 0]]
                    ],
                    [
                        sym("if"),
                        [
                            sym("and"),
                            [sym("!="), [sym("and"), sym("fl"), 2], 0],
                            [sym("!="), sym("c5"), 0],
                            [sym("!="), sym("cep"), 0]
                        ],
                        [
                            sym("let"),
                            [[sym("ctx"), sym("ptr"), [sym("alloca"), 40]]],
                            [
                                sym("$x3"),
                                sym("ctx"),
                                0,
                                sym("hpp"),
                                8,
                                sym("samplep"),
                                16,
                                sym("maskp"),
                                24,
                                [sym("+"), sym("cep"), 1536],
                                32,
                                sym("cmode")
                            ],
                            [
                                sym("if"),
                                [sym("=="), sym("suite"), 1],
                                [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ctx")]],
                                [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ctx")]]
                            ],
                            [sym("ret")]
                        ]
                    ],
                    [
                        sym("$x9"),
                        [
                            sym("kp_use"),
                            [
                                sym("if"),
                                [sym("and"), [sym("!="), sym("cep"), 0], [sym("=="), sym("cmode"), 2]],
                                [sym("+"), sym("cep"), 1600],
                                sym("hpp")
                            ]
                        ],
                        [
                            sym("$x12"),
                            [sym("and"), sym("fl"), 2],
                            [
                                sym("let"),
                                [[sym("ctx"), sym("ptr"), [sym("alloca"), 40]]],
                                [sym("$x3"), sym("ctx"), 0, sym("kp_use"), 8, sym("samplep"), 16, sym("maskp"), 24, 0, 32, 0],
                                [
                                    sym("if"),
                                    [sym("=="), sym("suite"), 1],
                                    [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ctx")]],
                                    [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ctx")]]
                                ]
                            ],
                            [
                                sym("progn"),
                                [
                                    sym("call-void"),
                                    "rt_w1d_aes_ecb_enc_sw_run",
                                    sym("kp_use"),
                                    [sym("if"), [sym("=="), sym("suite"), 1], 10, 14],
                                    sym("samplep"),
                                    sym("maskp")
                                ],
                                [sym("call-void"), "rt_w1d_aes_scrub_stack"]
                            ]
                        ]
                    ],
                    [sym("ret")]
                ]
            ],
            [
                sym("let*"),
                [
                    [
                        sym("ctr"),
                        sym("i64"),
                        [sym("zext"), sym("i64"), [sym("load"), sym("i32"), [sym("i64->ptr"), sym("samplep")], 0]]
                    ],
                    [sym("blk"), sym("ptr"), [sym("alloca"), 64]]
                ],
                [
                    sym("call-void"),
                    "rt_w1d_chacha20_block_hw",
                    sym("hpp"),
                    [sym("+"), sym("samplep"), 4],
                    sym("ctr"),
                    [sym("ptr->i64"), sym("blk")],
                    sym("fl")
                ],
                [
                    sym("store"),
                    sym("i64"),
                    [sym("i64->ptr"), sym("maskp")],
                    0,
                    [sym("load"), sym("i64"), sym("blk"), 0]
                ],
                [sym("call-void"), "rt_w1d_aead_zero_buf", sym("blk"), 64]
            ]
        ],
        [
            sym("routine"),
            "rt_w1d_sslot_quic_aead",
            [
                [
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
            [
                sym("if"),
                [sym("or"), [sym("=="), sym("suite"), 1], [sym("=="), sym("suite"), 2]],
                [
                    sym("let"),
                    [[sym("ctx"), sym("ptr"), [sym("alloca"), 112]]],
                    [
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
                    [
                        sym("$x12"),
                        [sym("and"), sym("fl"), 2],
                        [
                            sym("if"),
                            [sym("=="), sym("suite"), 1],
                            [sym("ret"), [sym("call"), "rt_aead_aes128_gcm_hw", [sym("ptr->i64"), sym("ctx")]]],
                            [sym("ret"), [sym("call"), "rt_aead_aes256_gcm_hw", [sym("ptr->i64"), sym("ctx")]]]
                        ],
                        [
                            sym("ret"),
                            [sym("call"), "rt_w1d_aes_gcm_sw", sym("ctx"), [sym("if"), [sym("=="), sym("suite"), 1], 10, 14]]
                        ]
                    ]
                ]
            ],
            [
                sym("$x12"),
                [sym("and"), sym("fl"), 68],
                [
                    sym("let"),
                    [[sym("ctx"), sym("ptr"), [sym("alloca"), 88]]],
                    [sym("call-void"), "rt_w1d_cc_ctx_init", sym("ctx"), sym("kp"), sym("np"), sym("ap"), sym("alen")],
                    [
                        sym("ret"),
                        [sym("call"), "rt_w1d_cc_aead_hw", sym("ctx"), sym("ip"), sym("plen"), sym("op"), sym("isdec")]
                    ]
                ]
            ],
            [
                sym("let"),
                [[sym("otk"), sym("ptr"), [sym("alloca"), 64]], [sym("ok"), sym("i64"), 0]],
                [sym("call-void"), "rt_w1d_chacha20_block_sw", sym("kp"), sym("np"), 0, sym("otk")],
                [
                    sym("$x13"),
                    sym("isdec"),
                    [
                        sym("progn"),
                        [
                            sym("if"),
                            [sym(">"), sym("plen"), 0],
                            [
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
                        [
                            sym("call-void"),
                            "rt_w1d_poly1305_aead",
                            sym("otk"),
                            sym("ap"),
                            sym("alen"),
                            sym("op"),
                            sym("plen"),
                            sym("tagp")
                        ],
                        [sym("set!"), sym("ok"), 1]
                    ],
                    [
                        sym("let"),
                        [[sym("tag"), sym("ptr"), [sym("alloca"), 16]]],
                        [
                            sym("call-void"),
                            "rt_w1d_poly1305_aead",
                            sym("otk"),
                            sym("ap"),
                            sym("alen"),
                            sym("ip"),
                            sym("plen"),
                            [sym("ptr->i64"), sym("tag")]
                        ],
                        [
                            sym("$x11"),
                            [sym("=="), [sym("call"), "rt_w1d_aead_tag_eq", [sym("ptr->i64"), sym("tag")], sym("tagp")], 1],
                            [
                                sym("if"),
                                [sym(">"), sym("plen"), 0],
                                [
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
                            [sym("set!"), sym("ok"), 1]
                        ],
                        [sym("call-void"), "rt_w1d_aead_zero_buf", sym("tag"), 16]
                    ]
                ],
                [sym("call-void"), "rt_w1d_aead_zero_buf", sym("otk"), 64],
                [sym("ret"), sym("ok")]
            ]
        ]
    ]

# Raw-pointer QUIC v1 packet seal executor (`rt_w1d_sslot_quic_seal_exec`).
# local
def xa_air_rt_w1d_sslot_quic_seal_exec():
    return [[sym("routine"), "rt_w1d_sslot_quic_seal_exec", [
        [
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
    ], sym("->"), [sym("i64")], [sym("attrs"), sym("noguard"), sym("noinline")], [sym("let*"), [
        [sym("fl"), sym("i64"), [sym("call"), "rt_w1d_aead_hw_flags"]],
        [sym("rawbuf"), sym("ptr"), [sym("alloca"), 96]],
        [sym("info"), sym("ptr"), [sym("alloca"), 24]],
        [
            sym("acq"),
            sym("i64"),
            [
                sym("call"),
                "rt_w1d_sslot_quic_acquire",
                sym("h"),
                sym("suite"),
                sym("fl"),
                sym("rawbuf"),
                sym("info")
            ]
        ]
    ], [sym("$x14"), [sym("<"), sym("acq"), 0], -1], [
        sym("let*"),
        [
            [
                sym("$x2"),
                sym("cep"),
                [sym("load"), sym("i64"), sym("info"), 0],
                sym("cmode"),
                [sym("load"), sym("i64"), sym("info"), 8],
                sym("basep"),
                [sym("load"), sym("i64"), sym("info"), 16],
                sym("kl"),
                [sym("if"), [sym("=="), sym("suite"), 1], 16, 32],
                sym("kp"),
                [sym("if"), [sym("=="), sym("cmode"), 2], 0, sym("basep")],
                sym("ivp"),
                [
                    sym("if"),
                    [sym("=="), sym("cmode"), 2],
                    [sym("+"), sym("cep"), 40],
                    [sym("+"), sym("basep"), sym("kl")]
                ],
                sym("hpp"),
                [
                    sym("if"),
                    [sym("=="), sym("cmode"), 2],
                    [sym("+"), sym("cep"), 1600],
                    [sym("+"), sym("basep"), [sym("+"), sym("kl"), 12]]
                ],
                sym("hdr_len"),
                [sym("+"), sym("pn_off"), sym("pn_len")]
            ],
            [sym("optr"), sym("ptr"), [sym("i64->ptr"), sym("op")]],
            [sym("iv"), sym("ptr"), [sym("i64->ptr"), sym("ivp")]],
            [
                sym("b0"),
                sym("i64"),
                [sym("or"), [sym("and"), [sym("$x5"), sym("optr"), 0], 252], [sym("-"), sym("pn_len"), 1]]
            ],
            [sym("nonce"), sym("ptr"), [sym("alloca"), 16]],
            [sym("mask"), sym("ptr"), [sym("alloca"), 16]],
            [sym("$x2"), sym("ok"), 0, sym("mc"), 0]
        ],
        [sym("$x4"), sym("optr"), 0, sym("b0")],
        [
            sym("if"),
            [sym("=="), sym("pn_len"), 4],
            [
                sym("store"),
                sym("i32"),
                [sym("i64->ptr"), [sym("+"), sym("op"), sym("pn_off")]],
                0,
                [sym("bswap32"), [sym("trunc"), sym("i32"), sym("pn")]]
            ],
            [
                sym("$x9"),
                [sym("j"), 0],
                [
                    sym("while"),
                    [sym("<"), sym("j"), sym("pn_len")],
                    [
                        sym("$x4"),
                        [sym("i64->ptr"), [sym("+"), sym("op"), [sym("+"), sym("pn_off"), sym("j")]]],
                        0,
                        [
                            sym("and"),
                            [sym("shr"), sym("pn"), [sym("shl"), [sym("-"), [sym("-"), sym("pn_len"), 1], sym("j")], 3]],
                            255
                        ]
                    ],
                    [sym("$x23"), sym("j"), 1]
                ]
            ]
        ],
        [sym("store"), sym("i32"), sym("nonce"), 0, [sym("load"), sym("i32"), sym("iv"), 0]],
        [
            sym("store"),
            sym("i32"),
            sym("nonce"),
            4,
            [
                sym("trunc"),
                sym("i32"),
                [
                    sym("xor"),
                    [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 4]],
                    [sym("zext"), sym("i64"), [sym("bswap32"), [sym("trunc"), sym("i32"), [sym("shr"), sym("pn"), 32]]]]
                ]
            ]
        ],
        [
            sym("store"),
            sym("i32"),
            sym("nonce"),
            8,
            [
                sym("trunc"),
                sym("i32"),
                [
                    sym("xor"),
                    [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 8]],
                    [sym("zext"), sym("i64"), [sym("bswap32"), [sym("trunc"), sym("i32"), sym("pn")]]]
                ]
            ]
        ],
        [
            sym("if"),
            [
                sym("and"),
                [sym("or"), [sym("=="), sym("suite"), 1], [sym("=="), sym("suite"), 2]],
                [sym("!="), [sym("and"), sym("fl"), 2], 0]
            ],
            [
                sym("let"),
                [[sym("ctx"), sym("ptr"), [sym("alloca"), 112]]],
                [
                    sym("$x3"),
                    sym("ctx"),
                    0,
                    sym("kp"),
                    8,
                    [sym("ptr->i64"), sym("nonce")],
                    16,
                    sym("op"),
                    24,
                    sym("hdr_len"),
                    32,
                    sym("ip"),
                    40,
                    sym("pt_len"),
                    48,
                    [sym("+"), sym("op"), sym("hdr_len")],
                    56,
                    [sym("+"), sym("op"), [sym("+"), sym("hdr_len"), sym("pt_len")]],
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
                [
                    sym("set!"),
                    sym("ok"),
                    [sym("call"), "rt_w1d_aes_gcm_hw_cached", sym("ctx"), sym("suite"), sym("cmode"), sym("pt_len")]
                ]
            ],
            [
                sym("set!"),
                sym("ok"),
                [
                    sym("call"),
                    "rt_w1d_sslot_quic_aead",
                    sym("suite"),
                    sym("fl"),
                    sym("kp"),
                    sym("cep"),
                    sym("cmode"),
                    [sym("ptr->i64"), sym("nonce")],
                    sym("op"),
                    sym("hdr_len"),
                    sym("ip"),
                    sym("pt_len"),
                    [sym("+"), sym("op"), sym("hdr_len")],
                    [sym("+"), sym("op"), [sym("+"), sym("hdr_len"), sym("pt_len")]],
                    0
                ]
            ]
        ],
        [
            sym("if"),
            [sym("=="), sym("ok"), 1],
            [
                sym("$x9"),
                [sym("b0_mask"), [sym("-"), 31, [sym("and"), [sym("shr"), sym("b0"), 3], 16]], sym("c5"), 0],
                [
                    sym("impl"),
                    [sym("x86-64"), [sym("set!"), sym("c5"), 1]],
                    [sym("aarch64"), [sym("set!"), sym("c5"), 1]],
                    [sym("portable"), [sym("set!"), sym("c5"), 0]]
                ],
                [
                    sym("if"),
                    [
                        sym("and"),
                        [sym("or"), [sym("=="), sym("suite"), 1], [sym("=="), sym("suite"), 2]],
                        [
                            sym("and"),
                            [sym("!="), [sym("and"), sym("fl"), 2], 0],
                            [sym("and"), [sym("!="), sym("c5"), 0], [sym("!="), sym("cep"), 0]]
                        ]
                    ],
                    [
                        sym("let"),
                        [[sym("ectx"), sym("ptr"), [sym("alloca"), 40]]],
                        [
                            sym("$x3"),
                            sym("ectx"),
                            0,
                            sym("hpp"),
                            8,
                            [sym("+"), sym("op"), [sym("+"), sym("pn_off"), 4]],
                            16,
                            [sym("ptr->i64"), sym("mask")],
                            24,
                            [sym("+"), sym("cep"), 1536],
                            32,
                            sym("cmode")
                        ],
                        [
                            sym("if"),
                            [sym("=="), sym("suite"), 1],
                            [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ectx")]],
                            [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ectx")]]
                        ]
                    ],
                    [
                        sym("call-void"),
                        "rt_w1d_sslot_quic_hp",
                        sym("suite"),
                        sym("fl"),
                        sym("hpp"),
                        sym("cep"),
                        sym("cmode"),
                        [sym("+"), sym("op"), [sym("+"), sym("pn_off"), 4]],
                        [sym("ptr->i64"), sym("mask")]
                    ]
                ],
                [
                    sym("$x4"),
                    sym("optr"),
                    0,
                    [sym("xor"), sym("b0"), [sym("and"), [sym("$x5"), sym("mask"), 0], sym("b0_mask")]]
                ],
                [
                    sym("if"),
                    [sym("=="), sym("pn_len"), 4],
                    [
                        sym("let"),
                        [[sym("pptr"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("op"), sym("pn_off")]]]],
                        [
                            sym("store"),
                            sym("i32"),
                            sym("pptr"),
                            0,
                            [
                                sym("trunc"),
                                sym("i32"),
                                [
                                    sym("xor"),
                                    [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("pptr"), 0]],
                                    [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("mask"), 1]]
                                ]
                            ]
                        ]
                    ],
                    [
                        sym("$x9"),
                        [sym("j"), 0],
                        [
                            sym("while"),
                            [sym("<"), sym("j"), sym("pn_len")],
                            [
                                sym("let*"),
                                [
                                    [
                                        sym("pptr"),
                                        sym("ptr"),
                                        [sym("i64->ptr"), [sym("+"), sym("op"), [sym("+"), sym("pn_off"), sym("j")]]]
                                    ],
                                    [sym("cur"), sym("i64"), [sym("$x5"), sym("pptr"), 0]]
                                ],
                                [
                                    sym("$x4"),
                                    sym("pptr"),
                                    0,
                                    [sym("xor"), sym("cur"), [sym("$x5"), sym("mask"), [sym("+"), 1, sym("j")]]]
                                ]
                            ],
                            [sym("$x23"), sym("j"), 1]
                        ]
                    ]
                ]
            ]
        ],
        [
            sym("impl"),
            [sym("wasm32"), [sym("progn")]],
            [
                sym("portable"),
                [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0]]
            ]
        ],
        [
            sym("if"),
            [
                sym("and"),
                [sym("!="), sym("cep"), 0],
                [sym("or"), [sym("!="), sym("cmode"), 2], [sym("!="), sym("mc"), 0]]
            ],
            [
                sym("if"),
                [sym("and"), [sym("=="), sym("cmode"), 1], [sym("!="), sym("ok"), 1]],
                [sym("call-void"), "rt_w1d_sslot_gcm_abort", sym("cep")],
                [sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
            ]
        ],
        [
            sym("if"),
            [sym("=="), sym("basep"), [sym("ptr->i64"), sym("rawbuf")]],
            [sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96]
        ],
        [sym("store-rel"), sym("i64"), sym("nonce"), 0, 0],
        [sym("store-rel"), sym("i64"), sym("nonce"), 8, 0],
        [sym("store-rel"), sym("i64"), sym("mask"), 0, 0],
        [sym("store-rel"), sym("i64"), sym("mask"), 8, 0],
        [sym("ret"), sym("ok")]
    ]]]]

# Zero-allocation QUIC v1 packet seal builtin entrypoints (`secret-slot-quic-1rtt-seal-into`).
# local
def xa_air_rt_w1d_sslot_quic_seal_into():
    return [[sym("routine"), "rt_w1d_sslot_quic_seal_into", [
        [sym("affine"), sym("i64")],
        [sym("pkt"), sym("val")],
        [sym("suitev"), sym("val")],
        [sym("hv"), sym("val")],
        [sym("pnv"), sym("val")],
        [sym("pnoffv"), sym("val")],
        [sym("pnlenv"), sym("val")],
        [sym("pt"), sym("val")],
        [sym("ptlenv"), sym("val")]
    ], sym("->"), [sym("val")], [
        sym("$x9"),
        [
            sym("dw"),
            [sym("val->i64"), sym("pkt")],
            sym("sw"),
            [sym("val->i64"), sym("pt")],
            sym("ws"),
            [sym("val->i64"), sym("suitev")],
            sym("wh"),
            [sym("val->i64"), sym("hv")],
            sym("wo"),
            [sym("val->i64"), sym("pnoffv")],
            sym("wl"),
            [sym("val->i64"), sym("pnlenv")],
            sym("wpl"),
            [sym("val->i64"), sym("ptlenv")]
        ],
        [sym("$x16"), [sym("!="), [sym("and"), sym("dw"), 7], 5], "rt_w1d_err_not_u8v_val", sym("dw")],
        [
            sym("$x16"),
            [sym("!="), [sym("and"), [sym("$x6"), sym("dw"), -5], 248], 248],
            "rt_w1d_err_not_u8v_val",
            sym("dw")
        ],
        [sym("$x16"), [sym("!="), [sym("and"), sym("sw"), 7], 5], "rt_w1d_err_not_u8v_val", sym("sw")],
        [
            sym("$x16"),
            [sym("!="), [sym("and"), [sym("$x6"), sym("sw"), -5], 248], 248],
            "rt_w1d_err_not_u8v_val",
            sym("sw")
        ],
        [
            sym("$x11"),
            [
                sym("!="),
                [
                    sym("and"),
                    [
                        sym("or"),
                        [sym("or"), sym("ws"), sym("wh")],
                        [sym("or"), [sym("or"), sym("wo"), sym("wl")], sym("wpl")]
                    ],
                    7
                ],
                0
            ],
            [sym("call-void"), "rt_err_not_num"],
            [sym("ret"), [None]]
        ],
        [
            sym("$x8"),
            [
                sym("pn"),
                [sym("call"), "rt_w1d_val_to_i64", sym("pnv")],
                sym("suite"),
                [sym("sar"), sym("ws"), 3],
                sym("h"),
                [sym("sar"), sym("wh"), 3],
                sym("pn_off"),
                [sym("sar"), sym("wo"), 3],
                sym("pn_len"),
                [sym("sar"), sym("wl"), 3],
                sym("pt_len"),
                [sym("sar"), sym("wpl"), 3],
                sym("dlen"),
                [sym("$x6"), sym("dw"), 3],
                sym("srclen"),
                [sym("$x6"), sym("sw"), 3],
                sym("same"),
                [sym("if"), [sym("=="), sym("dw"), sym("sw")], 1, 0],
                sym("u32lim"),
                [sym("shl"), 1, 32]
            ],
            [
                sym("$x11"),
                [
                    sym("or"),
                    [sym("<"), sym("suite"), 1],
                    [sym(">"), sym("suite"), 3],
                    [sym("<"), sym("pn"), 0],
                    [sym(">="), sym("pn"), [sym("shl"), 1, 62]]
                ],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                [sym("ret"), [None]]
            ],
            [
                sym("$x16"),
                [
                    sym("or"),
                    [sym("<"), sym("pn_off"), 1],
                    [sym("<"), sym("pn_len"), 1],
                    [sym(">"), sym("pn_len"), 4],
                    [sym("<"), sym("pt_len"), 0],
                    [sym("<"), [sym("+"), sym("pn_len"), sym("pt_len")], 4]
                ],
                "rt_prim_oob_val"
            ],
            [
                sym("if"),
                [
                    sym("or"),
                    [sym(">="), sym("pt_len"), sym("u32lim")],
                    [sym(">"), sym("pn_off"), [sym("-"), sym("dlen"), sym("pn_len")]]
                ],
                [
                    sym("if"),
                    [sym(">="), sym("pt_len"), sym("u32lim")],
                    [
                        sym("progn"),
                        [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_aead_too_long"]],
                        [sym("ret"), [None]]
                    ],
                    [sym("tailcall"), "rt_prim_oob_val"]
                ]
            ],
            [
                sym("$x9"),
                [sym("hdr_len"), [sym("+"), sym("pn_off"), sym("pn_len")]],
                [
                    sym("$x11"),
                    [sym(">="), sym("hdr_len"), sym("u32lim")],
                    [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_aead_too_long"]],
                    [sym("ret"), [None]]
                ],
                [
                    sym("$x16"),
                    [
                        sym("or"),
                        [sym("<"), [sym("-"), sym("dlen"), sym("hdr_len")], 16],
                        [sym(">"), sym("pt_len"), [sym("-"), [sym("-"), sym("dlen"), sym("hdr_len")], 16]]
                    ],
                    "rt_prim_oob_val"
                ],
                [
                    sym("$x13"),
                    sym("same"),
                    [sym("$x16"), [sym(">"), sym("pt_len"), sym("srclen")], "rt_prim_oob_val"],
                    [
                        sym("$x16"),
                        [sym(">"), sym("pt_len"), [sym("-"), sym("srclen"), sym("hdr_len")]],
                        "rt_prim_oob_val"
                    ]
                ],
                [
                    sym("$x9"),
                    [
                        sym("sb"),
                        [sym("tc-load"), sym("sandbox")],
                        sym("reuse"),
                        0,
                        sym("obj"),
                        0,
                        sym("dobj"),
                        [sym("-"), [sym("val->i64"), sym("pkt")], 5]
                    ],
                    [
                        sym("$x15"),
                        [
                            sym("and"),
                            [sym("!="), sym("affine"), 0],
                            [sym("!="), sym("sb"), 2],
                            [
                                sym("or"),
                                [
                                    sym("and"),
                                    [sym("=="), [sym("tc-load"), sym("arena-base")], 0],
                                    [
                                        sym("and"),
                                        [sym("u>="), sym("dobj"), [sym("tc-load"), sym("nursery-start")]],
                                        [sym("u<"), sym("dobj"), [sym("tc-load"), sym("nursery-end")]]
                                    ]
                                ],
                                [sym("=="), [sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1]
                            ]
                        ],
                        sym("reuse"),
                        1
                    ],
                    [
                        sym("if"),
                        [sym("=="), sym("sb"), 2],
                        [
                            sym("call-void"),
                            "rt_w1d_sb_charge",
                            [
                                sym("+"),
                                [sym("+"), 2, [sym("shr"), [sym("+"), sym("hdr_len"), sym("pt_len")], 4]],
                                [sym("$x13"), sym("reuse"), [sym("shr"), [sym("and"), [sym("+"), sym("dlen"), 23], -8], 6], 0]
                            ]
                        ]
                    ],
                    [
                        sym("if"),
                        [sym("=="), sym("reuse"), 1],
                        [sym("set!"), sym("obj"), [sym("-"), [sym("val->i64"), sym("pkt")], 5]],
                        [
                            sym("$x9"),
                            [sym("total"), [sym("and"), [sym("+"), sym("dlen"), 23], -8]],
                            [sym("set!"), sym("obj"), [sym("call"), "rt_alloc", sym("total")]],
                            [
                                sym("$x9"),
                                [sym("dsrc"), [sym("-"), [sym("val->i64"), sym("pkt")], 5]],
                                [
                                    sym("memcpy"),
                                    [sym("i64->ptr"), [sym("+"), sym("obj"), 8]],
                                    [sym("i64->ptr"), [sym("+"), sym("dsrc"), 8]],
                                    [sym("-"), sym("total"), 8]
                                ],
                                [
                                    sym("store"),
                                    sym("i64"),
                                    [sym("i64->ptr"), sym("obj")],
                                    0,
                                    [sym("and"), [sym("$x6"), sym("dsrc"), 0], -5]
                                ]
                            ]
                        ]
                    ],
                    [
                        sym("let*"),
                        [
                            [sym("res"), sym("val"), [sym("i64->val"), [sym("or"), sym("obj"), 5]]],
                            [
                                sym("$x2"),
                                sym("ip"),
                                [
                                    sym("+"),
                                    [sym("+"), [sym("val->i64"), sym("pt")], 11],
                                    [sym("if"), [sym("=="), sym("same"), 1], sym("hdr_len"), 0]
                                ],
                                sym("op"),
                                [sym("+"), [sym("val->i64"), sym("res")], 11],
                                sym("rc"),
                                [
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
                        [
                            sym("$x11"),
                            [sym("!="), sym("rc"), 1],
                            [
                                sym("$x13"),
                                sym("rc"),
                                [
                                    sym("call-void"),
                                    "rt_w1d_sslot_zero_bytes",
                                    [sym("i64->ptr"), sym("op")],
                                    [sym("+"), sym("hdr_len"), [sym("+"), sym("pt_len"), 16]]
                                ]
                            ],
                            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                            [sym("ret"), [None]]
                        ],
                        [sym("ret"), sym("res")]
                    ]
                ]
            ]
        ]
    ]], [
        sym("routine"),
        "rt_b_secret_slot_quic_1rtt_seal_into",
        [
            [sym("pkt"), sym("val")],
            [sym("suite"), sym("val")],
            [sym("h"), sym("val")],
            [sym("pn"), sym("val")],
            [sym("pnoff"), sym("val")],
            [sym("pnlen"), sym("val")],
            [sym("pt"), sym("val")],
            [sym("ptlen"), sym("val")]
        ],
        sym("val"),
        [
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
    ], [
        sym("routine"),
        "rt_fbip_secret_slot_quic_1rtt_seal_into",
        [
            [sym("pkt"), sym("val")],
            [sym("suite"), sym("val")],
            [sym("h"), sym("val")],
            [sym("pn"), sym("val")],
            [sym("pnoff"), sym("val")],
            [sym("pnlen"), sym("val")],
            [sym("pt"), sym("val")],
            [sym("ptlen"), sym("val")]
        ],
        sym("val"),
        [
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

# Raw-pointer QUIC v1 packet open executor (`rt_w1d_sslot_quic_open_exec`).
# local
def xa_air_rt_w1d_sslot_quic_open_exec():
    return [[sym("routine"), "rt_w1d_sslot_quic_open_exec", [
        [
            sym("$x7"),
            sym("suite"),
            sym("h"),
            sym("largest"),
            sym("pn_off"),
            sym("sp"),
            sym("op"),
            sym("pkt_len")
        ]
    ], sym("->"), [sym("i64")], [sym("attrs"), sym("noguard"), sym("noinline")], [sym("let*"), [
        [sym("fl"), sym("i64"), [sym("call"), "rt_w1d_aead_hw_flags"]],
        [sym("rawbuf"), sym("ptr"), [sym("alloca"), 96]],
        [sym("info"), sym("ptr"), [sym("alloca"), 24]],
        [
            sym("acq"),
            sym("i64"),
            [
                sym("call"),
                "rt_w1d_sslot_quic_acquire",
                sym("h"),
                sym("suite"),
                sym("fl"),
                sym("rawbuf"),
                sym("info")
            ]
        ]
    ], [sym("$x14"), [sym("<"), sym("acq"), 0], -1], [sym("let*"), [
        [
            sym("$x2"),
            sym("cep"),
            [sym("load"), sym("i64"), sym("info"), 0],
            sym("cmode"),
            [sym("load"), sym("i64"), sym("info"), 8],
            sym("basep"),
            [sym("load"), sym("i64"), sym("info"), 16],
            sym("kl"),
            [sym("if"), [sym("=="), sym("suite"), 1], 16, 32],
            sym("kp"),
            [sym("if"), [sym("=="), sym("cmode"), 2], 0, sym("basep")],
            sym("ivp"),
            [
                sym("if"),
                [sym("=="), sym("cmode"), 2],
                [sym("+"), sym("cep"), 40],
                [sym("+"), sym("basep"), sym("kl")]
            ],
            sym("hpp"),
            [
                sym("if"),
                [sym("=="), sym("cmode"), 2],
                [sym("+"), sym("cep"), 1600],
                [sym("+"), sym("basep"), [sym("+"), sym("kl"), 12]]
            ]
        ],
        [sym("nonce"), sym("ptr"), [sym("alloca"), 16]],
        [sym("mask"), sym("ptr"), [sym("alloca"), 16]],
        [sym("sptr"), sym("ptr"), [sym("i64->ptr"), sym("sp")]],
        [sym("optr"), sym("ptr"), [sym("i64->ptr"), sym("op")]],
        [sym("iv"), sym("ptr"), [sym("i64->ptr"), sym("ivp")]],
        [sym("c5"), sym("i64"), 0]
    ], [
        sym("impl"),
        [sym("x86-64"), [sym("set!"), sym("c5"), 1]],
        [sym("aarch64"), [sym("set!"), sym("c5"), 1]],
        [sym("portable"), [sym("set!"), sym("c5"), 0]]
    ], [
        sym("if"),
        [
            sym("and"),
            [sym("or"), [sym("=="), sym("suite"), 1], [sym("=="), sym("suite"), 2]],
            [
                sym("and"),
                [sym("!="), [sym("and"), sym("fl"), 2], 0],
                [sym("and"), [sym("!="), sym("c5"), 0], [sym("!="), sym("cep"), 0]]
            ]
        ],
        [
            sym("let"),
            [[sym("ectx"), sym("ptr"), [sym("alloca"), 40]]],
            [
                sym("$x3"),
                sym("ectx"),
                0,
                sym("hpp"),
                8,
                [sym("+"), sym("sp"), [sym("+"), sym("pn_off"), 4]],
                16,
                [sym("ptr->i64"), sym("mask")],
                24,
                [sym("+"), sym("cep"), 1536],
                32,
                sym("cmode")
            ],
            [
                sym("if"),
                [sym("=="), sym("suite"), 1],
                [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ectx")]],
                [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ectx")]]
            ]
        ],
        [
            sym("call-void"),
            "rt_w1d_sslot_quic_hp",
            sym("suite"),
            sym("fl"),
            sym("hpp"),
            sym("cep"),
            sym("cmode"),
            [sym("+"), sym("sp"), [sym("+"), sym("pn_off"), 4]],
            [sym("ptr->i64"), sym("mask")]
        ]
    ], [
        sym("$x8"),
        [
            sym("prot_b0"),
            [sym("$x5"), sym("sptr"), 0],
            sym("b0_mask"),
            [sym("-"), 31, [sym("and"), [sym("shr"), sym("prot_b0"), 3], 16]],
            sym("b0"),
            [sym("xor"), sym("prot_b0"), [sym("and"), [sym("$x5"), sym("mask"), 0], sym("b0_mask")]],
            sym("pn_len"),
            [sym("+"), [sym("and"), sym("b0"), 3], 1],
            sym("hdr_len"),
            [sym("+"), sym("pn_off"), sym("pn_len")],
            sym("pt_len"),
            [sym("-"), [sym("-"), sym("pkt_len"), sym("hdr_len")], 16],
            sym("trunc_pn"),
            0
        ],
        [
            sym("if"),
            [sym("and"), [sym("!="), sym("op"), sym("sp")], [sym(">"), sym("pn_off"), 1]],
            [
                sym("memcpy"),
                [sym("i64->ptr"), [sym("+"), sym("op"), 1]],
                [sym("i64->ptr"), [sym("+"), sym("sp"), 1]],
                [sym("-"), sym("pn_off"), 1]
            ]
        ],
        [sym("$x4"), sym("optr"), 0, sym("b0")],
        [
            sym("if"),
            [sym("=="), sym("pn_len"), 4],
            [
                sym("let"),
                [
                    [
                        sym("pnb32"),
                        sym("i32"),
                        [
                            sym("trunc"),
                            sym("i32"),
                            [
                                sym("xor"),
                                [
                                    sym("zext"),
                                    sym("i64"),
                                    [sym("load"), sym("i32"), [sym("i64->ptr"), [sym("+"), sym("sp"), sym("pn_off")]], 0]
                                ],
                                [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("mask"), 1]]
                            ]
                        ]
                    ]
                ],
                [sym("store"), sym("i32"), [sym("i64->ptr"), [sym("+"), sym("op"), sym("pn_off")]], 0, sym("pnb32")],
                [sym("set!"), sym("trunc_pn"), [sym("zext"), sym("i64"), [sym("bswap32"), sym("pnb32")]]]
            ],
            [
                sym("$x9"),
                [sym("j"), 0],
                [
                    sym("while"),
                    [sym("<"), sym("j"), sym("pn_len")],
                    [
                        sym("$x9"),
                        [
                            sym("pnb"),
                            [
                                sym("xor"),
                                [sym("$x5"), [sym("i64->ptr"), [sym("+"), sym("sp"), [sym("+"), sym("pn_off"), sym("j")]]], 0],
                                [sym("$x5"), sym("mask"), [sym("+"), 1, sym("j")]]
                            ]
                        ],
                        [sym("set!"), sym("trunc_pn"), [sym("or"), [sym("shl"), sym("trunc_pn"), 8], sym("pnb")]],
                        [
                            sym("$x4"),
                            [sym("i64->ptr"), [sym("+"), sym("op"), [sym("+"), sym("pn_off"), sym("j")]]],
                            0,
                            sym("pnb")
                        ]
                    ],
                    [sym("$x23"), sym("j"), 1]
                ]
            ]
        ],
        [
            sym("$x8"),
            [
                sym("full_pn"),
                [sym("call"), "rt_w1d_sslot_quic_decode_pn", sym("largest"), sym("trunc_pn"), sym("pn_len")],
                sym("ok"),
                0,
                sym("aead_ran"),
                0,
                sym("mc"),
                0
            ],
            [
                sym("$x11"),
                [sym("and"), [sym(">="), sym("full_pn"), 0], [sym("<"), sym("full_pn"), [sym("shl"), 1, 62]]],
                [sym("store"), sym("i32"), sym("nonce"), 0, [sym("load"), sym("i32"), sym("iv"), 0]],
                [
                    sym("store"),
                    sym("i32"),
                    sym("nonce"),
                    4,
                    [
                        sym("trunc"),
                        sym("i32"),
                        [
                            sym("xor"),
                            [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 4]],
                            [
                                sym("zext"),
                                sym("i64"),
                                [sym("bswap32"), [sym("trunc"), sym("i32"), [sym("shr"), sym("full_pn"), 32]]]
                            ]
                        ]
                    ]
                ],
                [
                    sym("store"),
                    sym("i32"),
                    sym("nonce"),
                    8,
                    [
                        sym("trunc"),
                        sym("i32"),
                        [
                            sym("xor"),
                            [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 8]],
                            [sym("zext"), sym("i64"), [sym("bswap32"), [sym("trunc"), sym("i32"), sym("full_pn")]]]
                        ]
                    ]
                ],
                [
                    sym("if"),
                    [
                        sym("and"),
                        [sym("or"), [sym("=="), sym("suite"), 1], [sym("=="), sym("suite"), 2]],
                        [sym("!="), [sym("and"), sym("fl"), 2], 0]
                    ],
                    [
                        sym("let"),
                        [[sym("ctx"), sym("ptr"), [sym("alloca"), 112]]],
                        [
                            sym("$x3"),
                            sym("ctx"),
                            0,
                            sym("kp"),
                            8,
                            [sym("ptr->i64"), sym("nonce")],
                            16,
                            sym("op"),
                            24,
                            sym("hdr_len"),
                            32,
                            [sym("+"), sym("sp"), sym("hdr_len")],
                            40,
                            sym("pt_len"),
                            48,
                            [sym("+"), sym("op"), sym("hdr_len")],
                            56,
                            [sym("+"), sym("sp"), [sym("+"), sym("hdr_len"), sym("pt_len")]],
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
                        [
                            sym("set!"),
                            sym("ok"),
                            [sym("call"), "rt_w1d_aes_gcm_hw_cached", sym("ctx"), sym("suite"), sym("cmode"), sym("pt_len")]
                        ]
                    ],
                    [
                        sym("set!"),
                        sym("ok"),
                        [
                            sym("call"),
                            "rt_w1d_sslot_quic_aead",
                            sym("suite"),
                            sym("fl"),
                            sym("kp"),
                            sym("cep"),
                            sym("cmode"),
                            [sym("ptr->i64"), sym("nonce")],
                            sym("op"),
                            sym("hdr_len"),
                            [sym("+"), sym("sp"), sym("hdr_len")],
                            sym("pt_len"),
                            [sym("+"), sym("op"), sym("hdr_len")],
                            [sym("+"), sym("sp"), [sym("+"), sym("hdr_len"), sym("pt_len")]],
                            1
                        ]
                    ]
                ],
                [sym("set!"), sym("aead_ran"), 1]
            ],
            [
                sym("impl"),
                [sym("wasm32"), [sym("progn")]],
                [
                    sym("portable"),
                    [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0]]
                ]
            ],
            [
                sym("if"),
                [
                    sym("and"),
                    [sym("!="), sym("cep"), 0],
                    [sym("or"), [sym("!="), sym("cmode"), 2], [sym("!="), sym("mc"), 0]]
                ],
                [
                    sym("if"),
                    [sym("and"), [sym("=="), sym("cmode"), 1], [sym("=="), sym("aead_ran"), 0]],
                    [sym("call-void"), "rt_w1d_sslot_gcm_abort", sym("cep")],
                    [sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
                ]
            ],
            [
                sym("if"),
                [sym("=="), sym("basep"), [sym("ptr->i64"), sym("rawbuf")]],
                [sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96]
            ],
            [sym("store-rel"), sym("i64"), sym("nonce"), 0, 0],
            [sym("store-rel"), sym("i64"), sym("nonce"), 8, 0],
            [sym("store-rel"), sym("i64"), sym("mask"), 0, 0],
            [sym("store-rel"), sym("i64"), sym("mask"), 8, 0],
            [
                sym("$x11"),
                [sym("=="), sym("ok"), 1],
                [
                    sym("store"),
                    sym("i64"),
                    [sym("i64->ptr"), [sym("+"), sym("op"), [sym("-"), sym("pkt_len"), 16]]],
                    0,
                    sym("full_pn")
                ],
                [
                    sym("store"),
                    sym("i32"),
                    [sym("i64->ptr"), [sym("+"), sym("op"), [sym("-"), sym("pkt_len"), 8]]],
                    0,
                    [sym("trunc"), sym("i32"), sym("hdr_len")]
                ],
                [
                    sym("store"),
                    sym("i32"),
                    [sym("i64->ptr"), [sym("+"), sym("op"), [sym("-"), sym("pkt_len"), 4]]],
                    0,
                    [sym("trunc"), sym("i32"), sym("pt_len")]
                ],
                [sym("ret"), 1]
            ],
            [sym("call-void"), "rt_w1d_sslot_zero_bytes", sym("optr"), sym("pkt_len")],
            [sym("ret"), 0]
        ]
    ]]]]]

# Zero-allocation QUIC v1 packet open builtin entrypoints (`secret-slot-quic-1rtt-open-into`).
# local
def xa_air_rt_w1d_sslot_quic_open_into():
    return [[
        sym("routine"),
        "rt_w1d_sslot_quic_open_into",
        [
            [sym("affine"), sym("i64")],
            [sym("dst"), sym("val")],
            [sym("suitev"), sym("val")],
            [sym("hv"), sym("val")],
            [sym("largestv"), sym("val")],
            [sym("pnoffv"), sym("val")],
            [sym("pkt"), sym("val")],
            [sym("pktlenv"), sym("val")]
        ],
        sym("->"),
        [sym("val")],
        [
            sym("$x9"),
            [
                sym("dw"),
                [sym("val->i64"), sym("dst")],
                sym("sw"),
                [sym("val->i64"), sym("pkt")],
                sym("ws"),
                [sym("val->i64"), sym("suitev")],
                sym("wh"),
                [sym("val->i64"), sym("hv")],
                sym("wo"),
                [sym("val->i64"), sym("pnoffv")],
                sym("wl"),
                [sym("val->i64"), sym("pktlenv")]
            ],
            [sym("$x16"), [sym("!="), [sym("and"), sym("dw"), 7], 5], "rt_w1d_err_not_u8v_val", sym("dw")],
            [
                sym("$x16"),
                [sym("!="), [sym("and"), [sym("$x6"), sym("dw"), -5], 248], 248],
                "rt_w1d_err_not_u8v_val",
                sym("dw")
            ],
            [sym("$x16"), [sym("!="), [sym("and"), sym("sw"), 7], 5], "rt_w1d_err_not_u8v_val", sym("sw")],
            [
                sym("$x16"),
                [sym("!="), [sym("and"), [sym("$x6"), sym("sw"), -5], 248], 248],
                "rt_w1d_err_not_u8v_val",
                sym("sw")
            ],
            [
                sym("$x11"),
                [
                    sym("!="),
                    [sym("and"), [sym("or"), [sym("or"), sym("ws"), sym("wh")], [sym("or"), sym("wo"), sym("wl")]], 7],
                    0
                ],
                [sym("call-void"), "rt_err_not_num"],
                [sym("ret"), [None]]
            ],
            [
                sym("$x8"),
                [
                    sym("largest"),
                    [sym("call"), "rt_w1d_val_to_i64", sym("largestv")],
                    sym("suite"),
                    [sym("sar"), sym("ws"), 3],
                    sym("h"),
                    [sym("sar"), sym("wh"), 3],
                    sym("pn_off"),
                    [sym("sar"), sym("wo"), 3],
                    sym("pkt_len"),
                    [sym("sar"), sym("wl"), 3],
                    sym("dlen"),
                    [sym("$x6"), sym("dw"), 3],
                    sym("srclen"),
                    [sym("$x6"), sym("sw"), 3],
                    sym("u32lim"),
                    [sym("shl"), 1, 32]
                ],
                [
                    sym("$x11"),
                    [
                        sym("or"),
                        [sym("<"), sym("suite"), 1],
                        [sym(">"), sym("suite"), 3],
                        [sym("<"), sym("largest"), -1],
                        [sym(">="), sym("largest"), [sym("shl"), 1, 62]]
                    ],
                    [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                    [sym("ret"), [None]]
                ],
                [
                    sym("$x16"),
                    [
                        sym("or"),
                        [sym("<"), sym("pn_off"), 1],
                        [sym("<"), sym("pkt_len"), 0],
                        [sym(">"), sym("pkt_len"), sym("srclen")],
                        [sym(">"), sym("pkt_len"), sym("dlen")]
                    ],
                    "rt_prim_oob_val"
                ],
                [
                    sym("$x11"),
                    [
                        sym("or"),
                        [sym(">="), sym("pn_off"), [sym("-"), sym("u32lim"), 4]],
                        [sym(">="), sym("pkt_len"), sym("u32lim")]
                    ],
                    [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_aead_too_long"]],
                    [sym("ret"), [None]]
                ],
                [
                    sym("$x9"),
                    [
                        sym("sb"),
                        [sym("tc-load"), sym("sandbox")],
                        sym("reuse"),
                        0,
                        sym("obj"),
                        0,
                        sym("dobj"),
                        [sym("-"), [sym("val->i64"), sym("dst")], 5]
                    ],
                    [
                        sym("$x15"),
                        [
                            sym("and"),
                            [sym("!="), sym("affine"), 0],
                            [sym("!="), sym("sb"), 2],
                            [
                                sym("or"),
                                [
                                    sym("and"),
                                    [sym("=="), [sym("tc-load"), sym("arena-base")], 0],
                                    [
                                        sym("and"),
                                        [sym("u>="), sym("dobj"), [sym("tc-load"), sym("nursery-start")]],
                                        [sym("u<"), sym("dobj"), [sym("tc-load"), sym("nursery-end")]]
                                    ]
                                ],
                                [sym("=="), [sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1]
                            ]
                        ],
                        sym("reuse"),
                        1
                    ],
                    [
                        sym("$x11"),
                        [
                            sym("or"),
                            [sym("<"), sym("pkt_len"), 21],
                            [sym(">"), sym("pn_off"), [sym("-"), sym("pkt_len"), 20]]
                        ],
                        [
                            sym("if"),
                            [sym("and"), [sym("=="), sym("reuse"), 1], [sym(">"), sym("pkt_len"), 0]],
                            [
                                sym("call-void"),
                                "rt_w1d_sslot_zero_bytes",
                                [sym("i64->ptr"), [sym("+"), [sym("val->i64"), sym("dst")], 11]],
                                sym("pkt_len")
                            ]
                        ],
                        [sym("ret"), [None]]
                    ],
                    [
                        sym("if"),
                        [sym("=="), sym("sb"), 2],
                        [
                            sym("call-void"),
                            "rt_w1d_sb_charge",
                            [
                                sym("+"),
                                [sym("+"), 2, [sym("shr"), sym("pkt_len"), 4]],
                                [sym("$x13"), sym("reuse"), [sym("shr"), [sym("and"), [sym("+"), sym("dlen"), 23], -8], 6], 0]
                            ]
                        ]
                    ],
                    [
                        sym("if"),
                        [sym("=="), sym("reuse"), 1],
                        [sym("set!"), sym("obj"), [sym("-"), [sym("val->i64"), sym("dst")], 5]],
                        [
                            sym("$x9"),
                            [sym("total"), [sym("and"), [sym("+"), sym("dlen"), 23], -8]],
                            [sym("set!"), sym("obj"), [sym("call"), "rt_alloc", sym("total")]],
                            [
                                sym("$x9"),
                                [sym("dsrc"), [sym("-"), [sym("val->i64"), sym("dst")], 5]],
                                [
                                    sym("memcpy"),
                                    [sym("i64->ptr"), [sym("+"), sym("obj"), 8]],
                                    [sym("i64->ptr"), [sym("+"), sym("dsrc"), 8]],
                                    [sym("-"), sym("total"), 8]
                                ],
                                [
                                    sym("store"),
                                    sym("i64"),
                                    [sym("i64->ptr"), sym("obj")],
                                    0,
                                    [sym("and"), [sym("$x6"), sym("dsrc"), 0], -5]
                                ]
                            ]
                        ]
                    ],
                    [
                        sym("let*"),
                        [
                            [sym("res"), sym("val"), [sym("i64->val"), [sym("or"), sym("obj"), 5]]],
                            [
                                sym("$x2"),
                                sym("sp"),
                                [sym("+"), [sym("val->i64"), sym("pkt")], 11],
                                sym("op"),
                                [sym("+"), [sym("val->i64"), sym("res")], 11],
                                sym("rc"),
                                [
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
                        [
                            sym("$x11"),
                            [sym("<"), sym("rc"), 0],
                            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                            [sym("ret"), [None]]
                        ],
                        [sym("$x14"), [sym("=="), sym("rc"), 1], sym("res")],
                        [sym("ret"), [None]]
                    ]
                ]
            ]
        ]
    ], [
        sym("routine"),
        "rt_b_secret_slot_quic_1rtt_open_into",
        [
            [sym("dst"), sym("val")],
            [sym("suite"), sym("val")],
            [sym("h"), sym("val")],
            [sym("largest"), sym("val")],
            [sym("pnoff"), sym("val")],
            [sym("pkt"), sym("val")],
            [sym("pktlen"), sym("val")]
        ],
        sym("val"),
        [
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
    ], [
        sym("routine"),
        "rt_fbip_secret_slot_quic_1rtt_open_into",
        [
            [sym("dst"), sym("val")],
            [sym("suite"), sym("val")],
            [sym("h"), sym("val")],
            [sym("largest"), sym("val")],
            [sym("pnoff"), sym("val")],
            [sym("pkt"), sym("val")],
            [sym("pktlen"), sym("val")]
        ],
        sym("val"),
        [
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

# Pre-expanded HW AES-GCM cache-HIT dispatcher + fast SecretSlot AES-128/256-ECB raw and string builtins.
# local
def xa_air_rt_w1d_sslot_ecb_routines():
    return [[
        sym("routine"),
        "rt_w1d_aes_gcm_hw_cached",
        [[sym("ctx"), sym("ptr")], [sym("$x7"), sym("alg"), sym("cmode"), sym("plen")]],
        sym("->"),
        [sym("i64")],
        [sym("attrs"), sym("noguard"), sym("no-tc")],
        [
            sym("impl"),
            [
                sym("x86-64"),
                [
                    sym("if"),
                    [sym("and"), [sym("=="), sym("cmode"), 2], [sym("<"), sym("plen"), 256]],
                    [
                        sym("if"),
                        [sym("=="), sym("alg"), 1],
                        [sym("ret"), [sym("call"), "rt_aead_aes128_gcm_fast_hw", [sym("ptr->i64"), sym("ctx")]]],
                        [sym("ret"), [sym("call"), "rt_aead_aes256_gcm_fast_hw", [sym("ptr->i64"), sym("ctx")]]]
                    ]
                ]
            ],
            [sym("portable"), [sym("progn")]]
        ],
        [
            sym("if"),
            [sym("=="), sym("alg"), 1],
            [sym("ret"), [sym("call"), "rt_aead_aes128_gcm_hw", [sym("ptr->i64"), sym("ctx")]]],
            [sym("ret"), [sym("call"), "rt_aead_aes256_gcm_hw", [sym("ptr->i64"), sym("ctx")]]]
        ]
    ], [
        sym("routine"),
        "rt_w1d_sslot_ecb_exec_slow",
        [[sym("$x7"), sym("alg"), sym("h"), sym("fl"), sym("bp"), sym("op")]],
        sym("->"),
        [sym("i64")],
        [sym("attrs"), sym("noguard"), sym("noinline")],
        [
            sym("let"),
            [
                [
                    sym("$x2"),
                    sym("wantk"),
                    [sym("if"), [sym("=="), sym("alg"), 5], 16, 32],
                    sym("nr"),
                    [sym("if"), [sym("=="), sym("alg"), 5], 10, 14]
                ],
                [sym("kbuf"), sym("ptr"), [sym("alloca"), 96]],
                [sym("info"), sym("ptr"), [sym("alloca"), 16]],
                [sym("c5"), sym("i64"), 0]
            ],
            [
                sym("impl"),
                [sym("x86-64"), [sym("set!"), sym("c5"), 1]],
                [sym("aarch64"), [sym("set!"), sym("c5"), 1]],
                [sym("portable"), [sym("set!"), sym("c5"), 0]]
            ],
            [
                sym("if"),
                [sym("and"), [sym("!="), [sym("and"), sym("fl"), 2], 0], [sym("!="), sym("c5"), 0]],
                [
                    sym("$x9"),
                    [
                        sym("klen"),
                        [sym("call"), "rt_w1d_sslot_gcm_acquire", sym("h"), sym("alg"), sym("fl"), sym("kbuf"), sym("info")]
                    ],
                    [
                        sym("$x11"),
                        [sym("!="), sym("klen"), sym("wantk")],
                        [sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 96],
                        [sym("ret"), -1]
                    ],
                    [
                        sym("let"),
                        [
                            [
                                sym("$x2"),
                                sym("cep"),
                                [sym("load"), sym("i64"), sym("info"), 0],
                                sym("cmode"),
                                [sym("load"), sym("i64"), sym("info"), 8]
                            ],
                            [sym("ctx"), sym("ptr"), [sym("alloca"), 40]],
                            [sym("mc"), sym("i64"), 0]
                        ],
                        [
                            sym("$x3"),
                            sym("ctx"),
                            0,
                            [sym("ptr->i64"), sym("kbuf")],
                            8,
                            sym("bp"),
                            16,
                            sym("op"),
                            24,
                            sym("cep"),
                            32,
                            sym("cmode")
                        ],
                        [
                            sym("if"),
                            [sym("=="), sym("alg"), 5],
                            [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ctx")]],
                            [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ctx")]]
                        ],
                        [
                            sym("impl"),
                            [sym("wasm32"), [sym("progn")]],
                            [
                                sym("portable"),
                                [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0]]
                            ]
                        ],
                        [
                            sym("if"),
                            [
                                sym("and"),
                                [sym("!="), sym("cep"), 0],
                                [sym("or"), [sym("!="), sym("cmode"), 2], [sym("!="), sym("mc"), 0]]
                            ],
                            [sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
                        ],
                        [
                            sym("if"),
                            [sym("!="), sym("cmode"), 2],
                            [sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 32]
                        ],
                        [sym("ret"), 1]
                    ]
                ]
            ],
            [
                sym("$x9"),
                [sym("kp"), [sym("call"), "rt_w1d_sslot_borrow", sym("h"), sym("wantk"), sym("kbuf")]],
                [sym("$x14"), [sym("=="), sym("kp"), 0], -1],
                [
                    sym("$x12"),
                    [sym("and"), sym("fl"), 2],
                    [
                        sym("let"),
                        [[sym("ctx"), sym("ptr"), [sym("alloca"), 40]]],
                        [sym("$x3"), sym("ctx"), 0, sym("kp"), 8, sym("bp"), 16, sym("op"), 24, 0, 32, 0],
                        [
                            sym("if"),
                            [sym("=="), sym("alg"), 5],
                            [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ctx")]],
                            [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ctx")]]
                        ]
                    ],
                    [
                        sym("progn"),
                        [sym("call-void"), "rt_w1d_aes_ecb_enc_sw_run", sym("kp"), sym("nr"), sym("bp"), sym("op")],
                        [sym("call-void"), "rt_w1d_aes_scrub_stack"]
                    ]
                ],
                [
                    sym("if"),
                    [sym("=="), sym("kp"), [sym("ptr->i64"), sym("kbuf")]],
                    [sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 32]
                ],
                [sym("ret"), 1]
            ]
        ]
    ], [
        sym("routine"),
        "rt_w1d_sslot_ecb_exec",
        [[sym("$x7"), sym("alg"), sym("h"), sym("bp"), sym("op"), sym("olen")]],
        sym("i64"),
        [sym("$x14"), [sym("<="), sym("h"), 0], -1],
        [
            sym("$x8"),
            [
                sym("f0"),
                [
                    sym("load-acq"),
                    sym("i64"),
                    [sym("i64->ptr"), [sym("val->i64"), [sym("data"), "rt_d_aead_hw_flags"]]],
                    0
                ],
                sym("fl"),
                [sym("$x12"), sym("f0"), sym("f0"), [sym("call"), "rt_w1d_aead_hw_flags"]],
                sym("fast_arch"),
                0,
                sym("mc"),
                1
            ],
            [
                sym("impl"),
                [sym("x86-64"), [sym("set!"), sym("fast_arch"), 1]],
                [sym("aarch64"), [sym("set!"), sym("fast_arch"), 1]],
                [sym("portable"), [sym("set!"), sym("fast_arch"), 0]]
            ],
            [
                sym("impl"),
                [sym("wasm32"), [sym("progn")]],
                [
                    sym("portable"),
                    [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0]]
                ]
            ],
            [
                sym("if"),
                [
                    sym("and"),
                    [sym("!="), sym("fast_arch"), 0],
                    [sym("=="), sym("mc"), 0],
                    [sym("!="), [sym("and"), sym("fl"), 2], 0]
                ],
                [
                    sym("let*"),
                    [
                        [sym("hdr"), sym("ptr"), [sym("i64->ptr"), [sym("call"), "rt_w1d_sslot_hdr"]]],
                        [
                            sym("$x2"),
                            sym("ctbl"),
                            [sym("load-acq"), sym("i64"), sym("hdr"), 32],
                            sym("tbl"),
                            [sym("load-acq"), sym("i64"), sym("hdr"), 8]
                        ]
                    ],
                    [
                        sym("if"),
                        [sym("and"), [sym("!="), sym("ctbl"), 0], [sym("!="), sym("tbl"), 0]],
                        [
                            sym("$x9"),
                            [sym("sh"), 0],
                            [
                                sym("impl"),
                                [sym("wasm32"), [sym("progn")]],
                                [
                                    sym("portable"),
                                    [
                                        sym("$x9"),
                                        [sym("b"), [sym("tc-load"), sym("base")]],
                                        [
                                            sym("set!"),
                                            sym("sh"),
                                            [sym("and"), [sym("+"), [sym("shr"), sym("b"), 14], [sym("shr"), sym("b"), 18]], 15]
                                        ]
                                    ]
                                ]
                            ],
                            [
                                sym("let*"),
                                [
                                    [
                                        sym("ep"),
                                        sym("i64"),
                                        [
                                            sym("+"),
                                            [sym("+"), sym("ctbl"), [sym("shl"), sym("sh"), 15]],
                                            [sym("shl"), [sym("and"), [sym("+"), sym("h"), sym("alg")], 15], 11]
                                        ]
                                    ],
                                    [sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]
                                ],
                                [
                                    sym("if"),
                                    [
                                        sym("and"),
                                        [sym("=="), [sym("load"), sym("i64"), sym("e"), 0], sym("h")],
                                        [sym("=="), [sym("load"), sym("i64"), sym("e"), 8], sym("alg")],
                                        [sym("=="), [sym("load"), sym("i64"), sym("e"), 24], sym("fl")],
                                        [sym("=="), [sym("load"), sym("i64"), sym("e"), 16], 2]
                                    ],
                                    [
                                        sym("let"),
                                        [
                                            [
                                                sym("sp"),
                                                sym("ptr"),
                                                [sym("i64->ptr"), [sym("+"), sym("tbl"), [sym("shl"), [sym("and"), sym("h"), 4095], 7]]]
                                            ]
                                        ],
                                        [
                                            sym("if"),
                                            [sym("=="), [sym("load"), sym("i64"), sym("sp"), 0], [sym("shr"), sym("h"), 12]],
                                            [
                                                sym("let"),
                                                [[sym("ctx"), sym("ptr"), [sym("alloca"), 40]]],
                                                [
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
                                                    [sym("if"), [sym("=="), sym("olen"), 5], 6, 2]
                                                ],
                                                [
                                                    sym("if"),
                                                    [sym("=="), sym("alg"), 5],
                                                    [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ctx")]],
                                                    [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ctx")]]
                                                ],
                                                [sym("ret"), 1]
                                            ],
                                            [sym("ret"), -1]
                                        ]
                                    ]
                                ]
                            ]
                        ]
                    ]
                ]
            ],
            [
                sym("if"),
                [sym("=="), sym("olen"), 16],
                [
                    sym("tailcall"),
                    "rt_w1d_sslot_ecb_exec_slow",
                    sym("alg"),
                    sym("h"),
                    sym("fl"),
                    sym("bp"),
                    sym("op")
                ],
                [
                    sym("let*"),
                    [
                        [sym("tmp"), sym("ptr"), [sym("alloca"), 16]],
                        [
                            sym("rc"),
                            sym("i64"),
                            [
                                sym("call"),
                                "rt_w1d_sslot_ecb_exec_slow",
                                sym("alg"),
                                sym("h"),
                                sym("fl"),
                                sym("bp"),
                                [sym("ptr->i64"), sym("tmp")]
                            ]
                        ]
                    ],
                    [
                        sym("$x11"),
                        [sym("<"), sym("rc"), 0],
                        [sym("call-void"), "rt_w1d_aead_zero_buf", sym("tmp"), 16],
                        [sym("ret"), -1]
                    ],
                    [
                        sym("store"),
                        sym("i32"),
                        [sym("i64->ptr"), sym("op")],
                        0,
                        [sym("load"), sym("i32"), sym("tmp"), 0]
                    ],
                    [sym("store"), sym("i8"), [sym("i64->ptr"), sym("op")], 4, [sym("load"), sym("i8"), sym("tmp"), 4]],
                    [sym("call-void"), "rt_w1d_aead_zero_buf", sym("tmp"), 16],
                    [sym("ret"), 1]
                ]
            ]
        ]
    ], [
        sym("routine"),
        "rt_w1d_sslot_ecb_str_slow",
        [[sym("$x7"), sym("alg"), sym("h")], [sym("blk"), sym("val")]],
        sym("->"),
        [sym("val")],
        [sym("attrs"), sym("noguard"), sym("noinline")],
        [
            sym("if"),
            [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
            [sym("call-void"), "rt_w1d_sb_charge", 4]
        ],
        [
            sym("let*"),
            [
                [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 16]],
                [
                    sym("rc"),
                    sym("i64"),
                    [
                        sym("call"),
                        "rt_w1d_sslot_ecb_exec",
                        sym("alg"),
                        sym("h"),
                        [sym("+"), [sym("-"), [sym("val->i64"), sym("blk")], 2], 16],
                        [sym("+"), [sym("-"), [sym("val->i64"), sym("out")], 2], 16],
                        16
                    ]
                ]
            ],
            [
                sym("$x11"),
                [sym("<"), sym("rc"), 0],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                [sym("ret"), [None]]
            ],
            [sym("ret"), sym("out")]
        ]
    ], [
        sym("routine"),
        "rt_w1d_sslot_ecb_str",
        [[sym("alg"), sym("i64")], [sym("hv"), sym("val")], [sym("blk"), sym("val")]],
        sym("val"),
        [
            sym("$x9"),
            [sym("wh"), [sym("val->i64"), sym("hv")], sym("wb"), [sym("val->i64"), sym("blk")]],
            [
                sym("$x11"),
                [sym("!="), [sym("and"), sym("wh"), 7], 0],
                [sym("call-void"), "rt_err_not_num"],
                [sym("ret"), [None]]
            ],
            [
                sym("$x11"),
                [sym("!="), [sym("and"), sym("wb"), 7], 2],
                [sym("call-void"), "rt_err_not_str"],
                [sym("ret"), [None]]
            ],
            [
                sym("$x11"),
                [sym("!="), [sym("$x6"), [sym("-"), sym("wb"), 2], 8], 16],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                [sym("ret"), [None]]
            ],
            [
                sym("$x8"),
                [
                    sym("h"),
                    [sym("sar"), sym("wh"), 3],
                    sym("hp0"),
                    [sym("hp-get")],
                    sym("lim"),
                    [sym("hl-get")],
                    sym("nxt"),
                    [sym("+"), sym("hp0"), 40]
                ],
                [
                    sym("$x16"),
                    [
                        sym("or"),
                        [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                        [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                        [sym("u<"), sym("nxt"), sym("hp0")],
                        [sym("u>"), sym("nxt"), sym("lim")]
                    ],
                    "rt_w1d_sslot_ecb_str_slow",
                    sym("alg"),
                    sym("h"),
                    sym("blk")
                ],
                [sym("hp-set"), sym("nxt")],
                [
                    sym("let"),
                    [[sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]]],
                    [sym("$x3"), sym("op"), 0, 10256, 8, 16, 32, 0],
                    [
                        sym("$x11"),
                        [
                            sym("<"),
                            [
                                sym("call"),
                                "rt_w1d_sslot_ecb_exec",
                                sym("alg"),
                                sym("h"),
                                [sym("+"), [sym("-"), sym("wb"), 2], 16],
                                [sym("+"), sym("hp0"), 16],
                                16
                            ],
                            0
                        ],
                        [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                        [sym("ret"), [None]]
                    ],
                    [sym("ret"), [sym("i64->val"), [sym("or"), sym("hp0"), 2]]]
                ]
            ]
        ]
    ], [
        sym("routine"),
        "rt_b_secret_slot_aes256_ecb",
        [[sym("hv"), sym("val")], [sym("blk"), sym("val")]],
        sym("val"),
        [sym("tailcall"), "rt_w1d_sslot_ecb_str", 6, sym("hv"), sym("blk")]
    ]]

# Zero-allocation FBIP `!u8-vec` SecretSlot ECB/HP & word builtins (`secret-slot-aes{128,256}-ecb-into`, `-ecb-u64`, `-hp-mask5`).
# local
def xa_air_rt_w1d_sslot_ecb_into_routines():
    return [
        [
            sym("routine"),
            "rt_w1d_sslot_ecb_into",
            [
                [sym("$x7"), sym("affine"), sym("alg")],
                [sym("dst"), sym("val")],
                [sym("hv"), sym("val")],
                [sym("src"), sym("val")],
                [sym("olenv"), sym("val")]
            ],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("dw"),
                    [sym("val->i64"), sym("dst")],
                    sym("sw"),
                    [sym("val->i64"), sym("src")],
                    sym("wh"),
                    [sym("val->i64"), sym("hv")],
                    sym("wo"),
                    [sym("val->i64"), sym("olenv")]
                ],
                [
                    sym("$x16"),
                    [
                        sym("or"),
                        [sym("!="), [sym("and"), sym("dw"), 7], 5],
                        [sym("!="), [sym("and"), [sym("$x6"), sym("dw"), -5], 248], 248]
                    ],
                    "rt_w1d_err_not_u8v_val",
                    sym("dw")
                ],
                [
                    sym("$x16"),
                    [
                        sym("or"),
                        [sym("!="), [sym("and"), sym("sw"), 7], 5],
                        [sym("!="), [sym("and"), [sym("$x6"), sym("sw"), -5], 248], 248]
                    ],
                    "rt_w1d_err_not_u8v_val",
                    sym("sw")
                ],
                [
                    sym("$x11"),
                    [sym("!="), [sym("and"), [sym("or"), sym("wh"), sym("wo")], 7], 0],
                    [sym("call-void"), "rt_err_not_num"],
                    [sym("ret"), [None]]
                ],
                [
                    sym("$x9"),
                    [
                        sym("h"),
                        [sym("sar"), sym("wh"), 3],
                        sym("olen"),
                        [sym("sar"), sym("wo"), 3],
                        sym("dlen"),
                        [sym("$x6"), sym("dw"), 3],
                        sym("slen"),
                        [sym("$x6"), sym("sw"), 3]
                    ],
                    [
                        sym("$x11"),
                        [sym("and"), [sym("!="), sym("olen"), 5], [sym("!="), sym("olen"), 16]],
                        [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                        [sym("ret"), [None]]
                    ],
                    [
                        sym("$x16"),
                        [sym("or"), [sym("<"), sym("slen"), 16], [sym("<"), sym("dlen"), sym("olen")]],
                        "rt_prim_oob_val"
                    ],
                    [
                        sym("$x9"),
                        [
                            sym("sb"),
                            [sym("tc-load"), sym("sandbox")],
                            sym("reuse"),
                            0,
                            sym("obj"),
                            0,
                            sym("dobj"),
                            [sym("-"), [sym("val->i64"), sym("dst")], 5]
                        ],
                        [
                            sym("$x15"),
                            [
                                sym("and"),
                                [sym("!="), sym("affine"), 0],
                                [sym("!="), sym("sb"), 2],
                                [
                                    sym("or"),
                                    [
                                        sym("and"),
                                        [sym("=="), [sym("tc-load"), sym("arena-base")], 0],
                                        [
                                            sym("and"),
                                            [sym("u>="), sym("dobj"), [sym("tc-load"), sym("nursery-start")]],
                                            [sym("u<"), sym("dobj"), [sym("tc-load"), sym("nursery-end")]]
                                        ]
                                    ],
                                    [sym("=="), [sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1]
                                ]
                            ],
                            sym("reuse"),
                            1
                        ],
                        [
                            sym("if"),
                            [sym("=="), sym("sb"), 2],
                            [
                                sym("call-void"),
                                "rt_w1d_sb_charge",
                                [
                                    sym("+"),
                                    4,
                                    [sym("$x13"), sym("reuse"), [sym("shr"), [sym("and"), [sym("+"), sym("dlen"), 23], -8], 6], 0]
                                ]
                            ]
                        ],
                        [
                            sym("if"),
                            [sym("=="), sym("reuse"), 1],
                            [sym("set!"), sym("obj"), [sym("-"), [sym("val->i64"), sym("dst")], 5]],
                            [
                                sym("$x9"),
                                [sym("total"), [sym("and"), [sym("+"), sym("dlen"), 23], -8]],
                                [sym("set!"), sym("obj"), [sym("call"), "rt_alloc", sym("total")]],
                                [
                                    sym("$x9"),
                                    [sym("dsrc"), [sym("-"), [sym("val->i64"), sym("dst")], 5]],
                                    [
                                        sym("memcpy"),
                                        [sym("i64->ptr"), [sym("+"), sym("obj"), 8]],
                                        [sym("i64->ptr"), [sym("+"), sym("dsrc"), 8]],
                                        [sym("-"), sym("total"), 8]
                                    ],
                                    [
                                        sym("store"),
                                        sym("i64"),
                                        [sym("i64->ptr"), sym("obj")],
                                        0,
                                        [sym("and"), [sym("$x6"), sym("dsrc"), 0], -5]
                                    ]
                                ]
                            ]
                        ],
                        [
                            sym("let"),
                            [[sym("res"), sym("val"), [sym("i64->val"), [sym("or"), sym("obj"), 5]]]],
                            [
                                sym("$x11"),
                                [
                                    sym("<"),
                                    [
                                        sym("call"),
                                        "rt_w1d_sslot_ecb_exec",
                                        sym("alg"),
                                        sym("h"),
                                        [sym("+"), [sym("val->i64"), sym("src")], 11],
                                        [sym("+"), [sym("val->i64"), sym("res")], 11],
                                        sym("olen")
                                    ],
                                    0
                                ],
                                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                                [sym("ret"), [None]]
                            ],
                            [sym("ret"), sym("res")]
                        ]
                    ]
                ]
            ]
        ],
        [
            sym("routine"),
            "rt_b_secret_slot_aes128_ecb_into",
            [
                [sym("dst"), sym("val")],
                [sym("h"), sym("val")],
                [sym("src"), sym("val")],
                [sym("olen"), sym("val")]
            ],
            sym("val"),
            [sym("tailcall"), "rt_w1d_sslot_ecb_into", 0, 5, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        [
            sym("routine"),
            "rt_fbip_secret_slot_aes128_ecb_into",
            [
                [sym("dst"), sym("val")],
                [sym("h"), sym("val")],
                [sym("src"), sym("val")],
                [sym("olen"), sym("val")]
            ],
            sym("val"),
            [sym("tailcall"), "rt_w1d_sslot_ecb_into", 1, 5, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        [
            sym("routine"),
            "rt_b_secret_slot_aes256_ecb_into",
            [
                [sym("dst"), sym("val")],
                [sym("h"), sym("val")],
                [sym("src"), sym("val")],
                [sym("olen"), sym("val")]
            ],
            sym("val"),
            [sym("tailcall"), "rt_w1d_sslot_ecb_into", 0, 6, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        [
            sym("routine"),
            "rt_fbip_secret_slot_aes256_ecb_into",
            [
                [sym("dst"), sym("val")],
                [sym("h"), sym("val")],
                [sym("src"), sym("val")],
                [sym("olen"), sym("val")]
            ],
            sym("val"),
            [sym("tailcall"), "rt_w1d_sslot_ecb_into", 1, 6, sym("dst"), sym("h"), sym("src"), sym("olen")]
        ],
        [
            sym("routine"),
            "rt_w1d_sslot_ecb_word",
            [
                [sym("mask5"), sym("i64")],
                [sym("hv"), sym("val")],
                [sym("src"), sym("val")],
                [sym("offv"), sym("val")]
            ],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("wh"),
                    [sym("val->i64"), sym("hv")],
                    sym("ws"),
                    [sym("val->i64"), sym("src")],
                    sym("wo"),
                    [sym("val->i64"), sym("offv")]
                ],
                [
                    sym("$x11"),
                    [sym("!="), [sym("and"), [sym("or"), sym("wh"), sym("wo")], 7], 0],
                    [sym("call-void"), "rt_err_not_num"],
                    [sym("ret"), [None]]
                ],
                [
                    sym("$x9"),
                    [sym("tag"), [sym("and"), sym("ws"), 7], sym("slen"), 0, sym("sbase"), 0],
                    [
                        sym("if"),
                        [sym("=="), sym("tag"), 2],
                        [
                            sym("progn"),
                            [
                                sym("$x10"),
                                sym("slen"),
                                [sym("$x6"), [sym("-"), sym("ws"), 2], 8],
                                sym("sbase"),
                                [sym("+"), [sym("-"), sym("ws"), 2], 16]
                            ]
                        ],
                        [
                            sym("if"),
                            [
                                sym("and"),
                                [sym("=="), sym("tag"), 5],
                                [sym("=="), [sym("and"), [sym("$x6"), sym("ws"), -5], 248], 248]
                            ],
                            [
                                sym("progn"),
                                [sym("$x10"), sym("slen"), [sym("$x6"), sym("ws"), 3], sym("sbase"), [sym("+"), sym("ws"), 11]]
                            ],
                            [
                                sym("progn"),
                                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                                [sym("ret"), [None]]
                            ]
                        ]
                    ],
                    [
                        sym("$x9"),
                        [sym("h"), [sym("sar"), sym("wh"), 3], sym("off"), [sym("sar"), sym("wo"), 3]],
                        [
                            sym("$x16"),
                            [
                                sym("or"),
                                [sym("<"), sym("off"), 0],
                                [sym("<"), sym("slen"), 16],
                                [sym(">"), sym("off"), [sym("-"), sym("slen"), 16]]
                            ],
                            "rt_prim_oob_val"
                        ],
                        [
                            sym("if"),
                            [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                            [sym("call-void"), "rt_w1d_sb_charge", 4]
                        ],
                        [
                            sym("let"),
                            [[sym("out16"), sym("ptr"), [sym("alloca"), 16]]],
                            [sym("$x3"), sym("out16"), 0, 0, 8, 0],
                            [
                                sym("$x9"),
                                [
                                    sym("rc"),
                                    [
                                        sym("call"),
                                        "rt_w1d_sslot_ecb_exec",
                                        5,
                                        sym("h"),
                                        [sym("+"), sym("sbase"), sym("off")],
                                        [sym("ptr->i64"), sym("out16")],
                                        [sym("$x12"), sym("mask5"), 5, 16]
                                    ],
                                    sym("w"),
                                    [sym("load"), sym("i64"), sym("out16"), 0]
                                ],
                                [sym("store-rel"), sym("i64"), sym("out16"), 0, 0],
                                [sym("store-rel"), sym("i64"), sym("out16"), 8, 0],
                                [sym("fence")],
                                [
                                    sym("$x11"),
                                    [sym("<"), sym("rc"), 0],
                                    [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                                    [sym("ret"), [None]]
                                ],
                                [
                                    sym("$x12"),
                                    sym("mask5"),
                                    [sym("ret"), [sym("fix-word"), [sym("shl"), [sym("and"), sym("w"), 1099511627775], 3]]],
                                    [sym("tailcall"), "rt_w1d_u64_to_val", sym("w")]
                                ]
                            ]
                        ]
                    ]
                ]
            ]
        ],
        [
            sym("routine"),
            "rt_b_secret_slot_aes128_ecb_u64",
            [[sym("hv"), sym("val")], [sym("src"), sym("val")], [sym("offv"), sym("val")]],
            sym("val"),
            [sym("tailcall"), "rt_w1d_sslot_ecb_word", 0, sym("hv"), sym("src"), sym("offv")]
        ],
        [
            sym("routine"),
            "rt_b_secret_slot_aes128_hp_mask5",
            [[sym("hv"), sym("val")], [sym("src"), sym("val")], [sym("offv"), sym("val")]],
            sym("val"),
            [sym("tailcall"), "rt_w1d_sslot_ecb_word", 1, sym("hv"), sym("src"), sym("offv")]
        ]
    ]

# Native fast stack-only HKDF-SHA256 expand and TLS 1.3 HKDF-Expand-Label string builtins.
# local
def xa_air_rt_w1d_hkdf_builtins():
    return [
        [
            sym("routine"),
            "rt_w1d_hkdf_expand_slow",
            [[sym("prk"), sym("val")], [sym("info"), sym("val")], [sym("olen"), sym("i64")]],
            sym("->"),
            [sym("val")],
            [sym("attrs"), sym("noguard"), sym("noinline")],
            [
                sym("if"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                [
                    sym("$x8"),
                    [
                        sym("p0"),
                        [sym("$x6"), [sym("-"), [sym("val->i64"), sym("prk")], 2], 8],
                        sym("i0"),
                        [sym("$x6"), [sym("-"), [sym("val->i64"), sym("info")], 2], 8]
                    ],
                    [
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        [
                            sym("+"),
                            2,
                            [
                                sym("shr"),
                                [
                                    sym("+"),
                                    [sym("if"), [sym(">"), sym("p0"), 64], sym("p0"), 0],
                                    [sym("*"), [sym("shr"), [sym("+"), sym("olen"), 31], 5], [sym("+"), sym("i0"), 64]]
                                ],
                                6
                            ]
                        ]
                    ]
                ]
            ],
            [
                sym("let*"),
                [
                    [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", sym("olen")]],
                    [
                        sym("$x2"),
                        sym("pk"),
                        [sym("-"), [sym("val->i64"), sym("prk")], 2],
                        sym("ik"),
                        [sym("-"), [sym("val->i64"), sym("info")], 2]
                    ]
                ],
                [
                    sym("$x11"),
                    [
                        sym("<"),
                        [
                            sym("call"),
                            "rt_zc_hkdf_sha256_expand_raw",
                            [sym("+"), sym("pk"), 16],
                            [sym("$x6"), sym("pk"), 8],
                            [sym("+"), sym("ik"), 16],
                            [sym("$x6"), sym("ik"), 8],
                            [sym("+"), [sym("-"), [sym("val->i64"), sym("out")], 2], 16],
                            sym("olen")
                        ],
                        0
                    ],
                    [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                    [sym("ret"), [None]]
                ],
                [sym("ret"), sym("out")]
            ]
        ],
        [
            sym("routine"),
            "rt_b_bytes_hkdf_sha256_expand",
            [[sym("prk"), sym("val")], [sym("info"), sym("val")], [sym("olenv"), sym("val")]],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("wp"),
                    [sym("val->i64"), sym("prk")],
                    sym("wi"),
                    [sym("val->i64"), sym("info")],
                    sym("wo"),
                    [sym("val->i64"), sym("olenv")]
                ],
                [
                    sym("$x16"),
                    [sym("or"), [sym("!="), [sym("and"), sym("wp"), 7], 2], [sym("!="), [sym("and"), sym("wi"), 7], 2]],
                    "rt_w1d_err_not_str_val"
                ],
                [
                    sym("$x11"),
                    [sym("!="), [sym("and"), sym("wo"), 7], 0],
                    [sym("call-void"), "rt_err_not_num"],
                    [sym("ret"), [None]]
                ],
                [
                    sym("$x9"),
                    [sym("olen"), [sym("sar"), sym("wo"), 3]],
                    [
                        sym("$x11"),
                        [sym("or"), [sym("<"), sym("olen"), 0], [sym(">"), sym("olen"), 8160]],
                        [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                        [sym("ret"), [None]]
                    ],
                    [
                        sym("$x8"),
                        [
                            sym("total"),
                            [sym("and"), [sym("+"), sym("olen"), 24], -8],
                            sym("hp0"),
                            [sym("hp-get")],
                            sym("nxt"),
                            [sym("+"), sym("hp0"), sym("total")]
                        ],
                        [
                            sym("$x16"),
                            [
                                sym("or"),
                                [sym(">"), sym("olen"), 256],
                                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                                [sym("u<"), sym("nxt"), sym("hp0")],
                                [sym("u>"), sym("nxt"), [sym("hl-get")]]
                            ],
                            "rt_w1d_hkdf_expand_slow",
                            sym("prk"),
                            sym("info"),
                            sym("olen")
                        ],
                        [sym("hp-set"), sym("nxt")],
                        [
                            sym("let"),
                            [
                                [sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]],
                                [sym("$x2"), sym("pk"), [sym("-"), sym("wp"), 2], sym("ik"), [sym("-"), sym("wi"), 2]]
                            ],
                            [
                                sym("$x3"),
                                sym("op"),
                                0,
                                [sym("or"), [sym("shl"), sym("total"), 8], 16],
                                8,
                                sym("olen"),
                                [sym("-"), sym("total"), 8],
                                0
                            ],
                            [
                                sym("$x11"),
                                [
                                    sym("<"),
                                    [
                                        sym("call"),
                                        "rt_zc_hkdf_sha256_expand_raw",
                                        [sym("+"), sym("pk"), 16],
                                        [sym("$x6"), sym("pk"), 8],
                                        [sym("+"), sym("ik"), 16],
                                        [sym("$x6"), sym("ik"), 8],
                                        [sym("+"), sym("hp0"), 16],
                                        sym("olen")
                                    ],
                                    0
                                ],
                                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                                [sym("ret"), [None]]
                            ],
                            [sym("ret"), [sym("i64->val"), [sym("or"), sym("hp0"), 2]]]
                        ]
                    ]
                ]
            ]
        ],
        [
            sym("routine"),
            "rt_w1d_hkdf_expand_label_slow",
            [
                [sym("sec"), sym("val")],
                [sym("lbl"), sym("val")],
                [sym("ctx"), sym("val")],
                [sym("olen"), sym("i64")]
            ],
            sym("->"),
            [sym("val")],
            [sym("attrs"), sym("noguard"), sym("noinline")],
            [
                sym("if"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                [
                    sym("$x8"),
                    [
                        sym("s0"),
                        [sym("$x6"), [sym("-"), [sym("val->i64"), sym("sec")], 2], 8],
                        sym("l0"),
                        [sym("$x6"), [sym("-"), [sym("val->i64"), sym("lbl")], 2], 8],
                        sym("c0"),
                        [sym("$x6"), [sym("-"), [sym("val->i64"), sym("ctx")], 2], 8]
                    ],
                    [
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        [
                            sym("+"),
                            3,
                            [
                                sym("shr"),
                                [
                                    sym("+"),
                                    [sym("if"), [sym(">"), sym("s0"), 64], sym("s0"), 0],
                                    [
                                        sym("*"),
                                        [sym("shr"), [sym("+"), sym("olen"), 31], 5],
                                        [sym("+"), [sym("+"), sym("l0"), sym("c0")], 74]
                                    ]
                                ],
                                6
                            ]
                        ]
                    ]
                ]
            ],
            [
                sym("let*"),
                [
                    [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", sym("olen")]],
                    [sym("args"), sym("ptr"), [sym("alloca"), 64]],
                    [
                        sym("$x2"),
                        sym("sk"),
                        [sym("-"), [sym("val->i64"), sym("sec")], 2],
                        sym("lk"),
                        [sym("-"), [sym("val->i64"), sym("lbl")], 2],
                        sym("ck"),
                        [sym("-"), [sym("val->i64"), sym("ctx")], 2]
                    ]
                ],
                [
                    sym("$x3"),
                    sym("args"),
                    0,
                    [sym("+"), sym("sk"), 16],
                    8,
                    [sym("$x6"), sym("sk"), 8],
                    16,
                    [sym("+"), sym("lk"), 16],
                    24,
                    [sym("$x6"), sym("lk"), 8],
                    32,
                    [sym("+"), sym("ck"), 16],
                    40,
                    [sym("$x6"), sym("ck"), 8],
                    48,
                    [sym("+"), [sym("-"), [sym("val->i64"), sym("out")], 2], 16],
                    56,
                    sym("olen")
                ],
                [
                    sym("$x11"),
                    [sym("<"), [sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", sym("args")], 0],
                    [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                    [sym("ret"), [None]]
                ],
                [sym("ret"), sym("out")]
            ]
        ],
        [
            sym("routine"),
            "rt_b_bytes_hkdf_sha256_expand_label",
            [
                [sym("sec"), sym("val")],
                [sym("lbl"), sym("val")],
                [sym("ctx"), sym("val")],
                [sym("olenv"), sym("val")]
            ],
            sym("val"),
            [
                sym("$x9"),
                [
                    sym("ws"),
                    [sym("val->i64"), sym("sec")],
                    sym("wl"),
                    [sym("val->i64"), sym("lbl")],
                    sym("wc"),
                    [sym("val->i64"), sym("ctx")],
                    sym("wo"),
                    [sym("val->i64"), sym("olenv")]
                ],
                [
                    sym("$x16"),
                    [
                        sym("or"),
                        [sym("!="), [sym("and"), sym("ws"), 7], 2],
                        [sym("or"), [sym("!="), [sym("and"), sym("wl"), 7], 2], [sym("!="), [sym("and"), sym("wc"), 7], 2]]
                    ],
                    "rt_w1d_err_not_str_val"
                ],
                [
                    sym("$x11"),
                    [sym("!="), [sym("and"), sym("wo"), 7], 0],
                    [sym("call-void"), "rt_err_not_num"],
                    [sym("ret"), [None]]
                ],
                [
                    sym("$x8"),
                    [
                        sym("olen"),
                        [sym("sar"), sym("wo"), 3],
                        sym("sk"),
                        [sym("-"), sym("ws"), 2],
                        sym("lk"),
                        [sym("-"), sym("wl"), 2],
                        sym("ck"),
                        [sym("-"), sym("wc"), 2],
                        sym("llen"),
                        [sym("$x6"), sym("lk"), 8],
                        sym("clen"),
                        [sym("$x6"), sym("ck"), 8]
                    ],
                    [
                        sym("$x11"),
                        [
                            sym("or"),
                            [sym("<"), sym("olen"), 0],
                            [sym(">"), sym("olen"), 8160],
                            [sym("<"), sym("llen"), 1],
                            [sym(">"), sym("llen"), 249],
                            [sym(">"), sym("clen"), 255]
                        ],
                        [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                        [sym("ret"), [None]]
                    ],
                    [
                        sym("$x8"),
                        [
                            sym("total"),
                            [sym("and"), [sym("+"), sym("olen"), 24], -8],
                            sym("hp0"),
                            [sym("hp-get")],
                            sym("nxt"),
                            [sym("+"), sym("hp0"), sym("total")]
                        ],
                        [
                            sym("$x16"),
                            [
                                sym("or"),
                                [sym(">"), sym("olen"), 256],
                                [sym("=="), [sym("tc-load"), sym("sandbox")], 2],
                                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0],
                                [sym("u<"), sym("nxt"), sym("hp0")],
                                [sym("u>"), sym("nxt"), [sym("hl-get")]]
                            ],
                            "rt_w1d_hkdf_expand_label_slow",
                            sym("sec"),
                            sym("lbl"),
                            sym("ctx"),
                            sym("olen")
                        ],
                        [sym("hp-set"), sym("nxt")],
                        [
                            sym("let"),
                            [
                                [sym("op"), sym("ptr"), [sym("i64->ptr"), sym("hp0")]],
                                [sym("args"), sym("ptr"), [sym("alloca"), 64]]
                            ],
                            [
                                sym("$x3"),
                                sym("op"),
                                0,
                                [sym("or"), [sym("shl"), sym("total"), 8], 16],
                                8,
                                sym("olen"),
                                [sym("-"), sym("total"), 8],
                                0
                            ],
                            [
                                sym("$x3"),
                                sym("args"),
                                0,
                                [sym("+"), sym("sk"), 16],
                                8,
                                [sym("$x6"), sym("sk"), 8],
                                16,
                                [sym("+"), sym("lk"), 16],
                                24,
                                sym("llen"),
                                32,
                                [sym("+"), sym("ck"), 16],
                                40,
                                sym("clen"),
                                48,
                                [sym("+"), sym("hp0"), 16],
                                56,
                                sym("olen")
                            ],
                            [
                                sym("$x11"),
                                [sym("<"), [sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", sym("args")], 0],
                                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                                [sym("ret"), [None]]
                            ],
                            [sym("ret"), [sym("i64->val"), [sym("or"), sym("hp0"), 2]]]
                        ]
                    ]
                ]
            ]
        ]
    ]

# Constant-time keyed HMAC-SHA384 midstate builtins (`bytes-hmac-sha384-init`, `bytes-hmac-sha384-mac`), parsed
# from a compact source string for zero static .bss growth. Uses AVX-512VL / BMI2 / ARMv8.2 SHA-512 leaves + SW fallback.
# Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
# local
def xa_air_rt_w1d_hmac384_routines_0():
    return [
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

# Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
# local
def xa_air_rt_w1d_hmac384_routines_1():
    return [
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

# Unpack and parse `xa-air-rt-w1d-hmac384-routines` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
# local
def xa_air_rt_w1d_hmac384_routines():
    return xa_air_rt_w1d_parse7(xa_append_fast(xa_air_rt_w1d_hmac384_routines_0(), xa_air_rt_w1d_hmac384_routines_1()))

# Unexpanded compact keyed HMAC-SHA256, HMAC-SHA384, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list.
# local
def xa_air_rt_w1d_hmac_raw():
    return xa_air_rt_w1d_concat(
        [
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

# Complete keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (eagerly expanded).
def xa_air_rt_w1d_hmac_routines():
    return xa_air_rt_w1n_expand_list(xa_air_rt_w1d_hmac_raw(), None, xa_air_rt_w1n_stmpl(), None)

# Lazy keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (expanded on demand).
def xa_air_rt_w1d_hmac_routines_lazy():
    return xa_air_rt_w1n_lazy_list(xa_air_rt_w1d_hmac_raw(), sym("w2p"), None, None)

