// [Alien pure view (rust) | 22 fns, 0 structs | 0 effectful]
// Alien semantics helpers used below
// al_truthy(v): false only for nil (0, "", empty vec are true); al_or(a, f): first non-nil
// al_eq(a, b): identity (numbers by value); al_equal: structural; al_at(v, i): string -> byte, i < 0 counts from the end
// al_vec_ref(v, i): negative i counts from the end, out of range is an error
// al_map_get_or(m, k, d): lookup preserving nil; al_map_fold(fn, init, m): unordered entry fold; al_vec_get_or(v, i, d): safe indexed get; al_list_head_or(xs, d): head or default
pub trait AlienTruthy { fn is_alien_truthy(&self) -> bool; } // nil is the only false value
impl AlienTruthy for bool { fn is_alien_truthy(&self) -> bool { *self } }
impl<T> AlienTruthy for Option<T> { fn is_alien_truthy(&self) -> bool { self.is_some() } } // nil is spelled None
impl<T> AlienTruthy for Vec<T> { fn is_alien_truthy(&self) -> bool { true } } // an empty vec is true in Alien
impl<T> AlienTruthy for [T] { fn is_alien_truthy(&self) -> bool { true } }
impl<T: AlienTruthy + ?Sized> AlienTruthy for &T { fn is_alien_truthy(&self) -> bool { (**self).is_alien_truthy() } }
macro_rules! alien_truthy_always { ($($t:ty),+) => { $(impl AlienTruthy for $t { fn is_alien_truthy(&self) -> bool { true } })+ }; }
alien_truthy_always!(i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize, f32, f64, char, str, String);
fn al_truthy<T: AlienTruthy + ?Sized>(x: &T) -> bool { x.is_alien_truthy() }

/// Serialize a list of unsigned 32-bit integers into little-endian bytes for static .rodata.
// local
fn xa_air_rt_w1d_sha1_u32_bytes(ws: Val, acc: Val) -> Val {
    if ws.is_none() {
        reverse(acc)
    } else {
        let w = head(ws);
        xa_air_rt_w1d_sha1_u32_bytes(tail(ws), cons(((w >> 24) & 255), cons(((w >> 16) & 255), cons(((w >> 8) & 255), cons((w & 255), acc)))))
    }
}

/// Static FIPS 180-4 Section 5.3.1 SHA-1 initial hash values H0..H4 in native little-endian u32 order.
pub fn xa_air_rt_w1d_sha1_data() -> Val {
    vec![
        vec![
            sym("data"),
            "rt_d_sha1_iv",
            "raw",
            xa_air_rt_w1d_sha1_u32_bytes(vec![1732584193, 4023233417, 2562383102, 271733878, 3285377520], None)
        ]
    ]
}

/// Compact constant-time 80-round FIPS 180-4 SHA-1 multi-block SW fallback compressor `rt_w1d_sha1_compress`.
// local
fn xa_air_rt_w1d_sha1_compress_routine() -> Val {
    vec![sym("routine"), "rt_w1d_sha1_compress", vec![
        vec![sym("st"), sym("ptr")],
        vec![sym("$x7"), sym("blk"), sym("nblks")],
        vec![sym("wp"), sym("ptr")]
    ], sym("->"), None, vec![sym("attrs"), sym("noguard")], vec![
        sym("let"),
        vec![
            vec![sym("bp"), sym("ptr"), vec![sym("i64->ptr"), sym("blk")]],
            vec![sym("rem"), sym("i64"), sym("nblks")]
        ],
        vec![
            sym("while"),
            vec![sym(">"), sym("rem"), 0],
            vec![
                sym("$x9"),
                vec![
                    sym("a"),
                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 0]],
                    sym("b"),
                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 4]],
                    sym("c"),
                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 8]],
                    sym("d"),
                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 12]],
                    sym("e"),
                    vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 16]],
                    sym("rnd"),
                    0
                ],
                vec![
                    sym("while"),
                    vec![sym("<"), sym("rnd"), 80],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("s"),
                            vec![sym("and"), sym("rnd"), 15],
                            sym("s4"),
                            vec![sym("shl"), sym("s"), 2],
                            sym("w"),
                            vec![
                                sym("if"),
                                vec![sym("<"), sym("rnd"), 16],
                                vec![
                                    sym("zext"),
                                    sym("i64"),
                                    vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("bp"), sym("s4")]]
                                ],
                                vec![
                                    sym("rotr32"),
                                    vec![
                                        sym("xor"),
                                        vec![
                                            sym("xor"),
                                            vec![
                                                sym("zext"),
                                                sym("i64"),
                                                vec![
                                                    sym("load"),
                                                    sym("i32"),
                                                    sym("wp"),
                                                    vec![sym("shl"), vec![sym("and"), vec![sym("+"), sym("s"), 13], 15], 2]
                                                ]
                                            ],
                                            vec![
                                                sym("zext"),
                                                sym("i64"),
                                                vec![
                                                    sym("load"),
                                                    sym("i32"),
                                                    sym("wp"),
                                                    vec![sym("shl"), vec![sym("and"), vec![sym("+"), sym("s"), 8], 15], 2]
                                                ]
                                            ]
                                        ],
                                        vec![
                                            sym("xor"),
                                            vec![
                                                sym("zext"),
                                                sym("i64"),
                                                vec![
                                                    sym("load"),
                                                    sym("i32"),
                                                    sym("wp"),
                                                    vec![sym("shl"), vec![sym("and"), vec![sym("+"), sym("s"), 2], 15], 2]
                                                ]
                                            ],
                                            vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("wp"), sym("s4")]]
                                        ]
                                    ],
                                    31
                                ]
                            ],
                            sym("f"),
                            vec![
                                sym("if"),
                                vec![sym("<"), sym("rnd"), 20],
                                vec![sym("xor"), sym("d"), vec![sym("and"), sym("b"), vec![sym("xor"), sym("c"), sym("d")]]],
                                vec![
                                    sym("if"),
                                    vec![sym("<"), sym("rnd"), 40],
                                    vec![sym("xor"), sym("b"), vec![sym("xor"), sym("c"), sym("d")]],
                                    vec![
                                        sym("if"),
                                        vec![sym("<"), sym("rnd"), 60],
                                        vec![
                                            sym("or"),
                                            vec![sym("and"), sym("b"), sym("c")],
                                            vec![sym("and"), sym("d"), vec![sym("or"), sym("b"), sym("c")]]
                                        ],
                                        vec![sym("xor"), sym("b"), vec![sym("xor"), sym("c"), sym("d")]]
                                    ]
                                ]
                            ],
                            sym("k"),
                            vec![
                                sym("if"),
                                vec![sym("<"), sym("rnd"), 20],
                                1518500249,
                                vec![
                                    sym("if"),
                                    vec![sym("<"), sym("rnd"), 40],
                                    1859775393,
                                    vec![sym("if"), vec![sym("<"), sym("rnd"), 60], -1894007588, -899497514]
                                ]
                            ],
                            sym("t0"),
                            vec![
                                sym("+"),
                                vec![
                                    sym("+"),
                                    vec![sym("+"), sym("e"), vec![sym("rotr32"), sym("a"), 27]],
                                    vec![sym("+"), sym("f"), sym("k")]
                                ],
                                sym("w")
                            ]
                        ],
                        vec![sym("store"), sym("i32"), sym("wp"), sym("s4"), vec![sym("trunc"), sym("i32"), sym("w")]],
                        vec![
                            sym("$x10"),
                            sym("e"),
                            sym("d"),
                            sym("d"),
                            sym("c"),
                            sym("c"),
                            vec![sym("rotr32"), sym("b"), 2],
                            sym("b"),
                            sym("a"),
                            sym("a"),
                            sym("t0")
                        ],
                        vec![sym("$x23"), sym("rnd"), 1]
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    sym("st"),
                    0,
                    vec![
                        sym("trunc"),
                        sym("i32"),
                        vec![sym("+"), vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 0]], sym("a")]
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    sym("st"),
                    4,
                    vec![
                        sym("trunc"),
                        sym("i32"),
                        vec![sym("+"), vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 4]], sym("b")]
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    sym("st"),
                    8,
                    vec![
                        sym("trunc"),
                        sym("i32"),
                        vec![sym("+"), vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 8]], sym("c")]
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    sym("st"),
                    12,
                    vec![
                        sym("trunc"),
                        sym("i32"),
                        vec![
                            sym("+"),
                            vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 12]],
                            sym("d")
                        ]
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i32"),
                    sym("st"),
                    16,
                    vec![
                        sym("trunc"),
                        sym("i32"),
                        vec![
                            sym("+"),
                            vec![sym("zext"), sym("i64"), vec![sym("load"), sym("i32"), sym("st"), 16]],
                            sym("e")
                        ]
                    ]
                ],
                vec![sym("set!"), sym("bp"), vec![sym("ptr+"), sym("bp"), 64]],
                vec![sym("$x24"), sym("rem"), 1]
            ]
        ]
    ]]
}

/// SHA-1 block-zero helper, HW leaf stub, raw driver and `bytes-sha1` builtin entrypoint.
// local
fn xa_air_rt_w1d_sha1_hash_routines() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_sha1_blocks_shani",
            vec![vec![sym("st"), sym("ptr")], vec![sym("$x7"), sym("blk"), sym("nblks")]],
            sym("->"),
            None,
            vec![sym("attrs"), sym("noguard"), sym("no-tc"), sym("noinline"), sym("hw-sha1")],
            vec![sym("ret")]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sha1_zero64",
            vec![vec![sym("p"), sym("ptr")]],
            sym("->"),
            None,
            vec![sym("attrs"), sym("noguard")],
            vec![sym("$x3"), sym("p"), 0, 0, 8, 0, 16, 0, 24, 0, 32, 0, 40, 0, 48, 0, 56, 0]
        ],
        vec![
            sym("routine"),
            "rt_w1d_sha1_raw",
            vec![vec![sym("$x7"), sym("mp"), sym("mlen"), sym("op")]],
            sym("->"),
            None,
            vec![sym("attrs"), sym("noguard")],
            vec![
                sym("let*"),
                vec![
                    vec![
                        sym("iv"),
                        sym("ptr"),
                        vec![sym("i64->ptr"), vec![sym("val->i64"), vec![sym("data"), "rt_d_sha1_iv"]]]
                    ],
                    vec![sym("shani"), sym("i64"), vec![sym("call"), "rt_w1d_sha256_hw_flag"]],
                    vec![sym("scr"), sym("ptr"), vec![sym("alloca"), 224]],
                    vec![sym("st"), sym("ptr"), sym("scr")],
                    vec![sym("wp"), sym("ptr"), vec![sym("ptr+"), sym("scr"), 24]],
                    vec![sym("blk"), sym("ptr"), vec![sym("ptr+"), sym("scr"), 88]],
                    vec![
                        sym("$x2"),
                        sym("nfull"),
                        vec![sym("shr"), sym("mlen"), 6],
                        sym("rem"),
                        vec![sym("and"), sym("mlen"), 63]
                    ]
                ],
                vec![
                    sym("$x3"),
                    sym("st"),
                    0,
                    vec![sym("load"), sym("i64"), sym("iv"), 0],
                    8,
                    vec![sym("load"), sym("i64"), sym("iv"), 8]
                ],
                vec![sym("store"), sym("i32"), sym("st"), 16, vec![sym("load"), sym("i32"), sym("iv"), 16]],
                vec![
                    sym("if"),
                    vec![sym(">"), sym("nfull"), 0],
                    vec![
                        sym("if"),
                        vec![sym("=="), sym("shani"), 1],
                        vec![sym("call-void"), "rt_sha1_blocks_shani", sym("st"), sym("mp"), sym("nfull")],
                        vec![sym("call-void"), "rt_w1d_sha1_compress", sym("st"), sym("mp"), sym("nfull"), sym("wp")]
                    ]
                ],
                vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("blk")],
                vec![
                    sym("if"),
                    vec![sym(">="), sym("rem"), 56],
                    vec![sym("call-void"), "rt_w1d_sha1_zero64", vec![sym("ptr+"), sym("blk"), 64]]
                ],
                vec![
                    sym("if"),
                    vec![sym(">"), sym("rem"), 0],
                    vec![
                        sym("memcpy"),
                        sym("blk"),
                        vec![sym("i64->ptr"), vec![sym("+"), sym("mp"), vec![sym("shl"), sym("nfull"), 6]]],
                        sym("rem")
                    ]
                ],
                vec![sym("$x4"), sym("blk"), sym("rem"), 128],
                vec![
                    sym("$x9"),
                    vec![sym("nb"), vec![sym("if"), vec![sym(">="), sym("rem"), 56], 2, 1]],
                    vec![
                        sym("store"),
                        sym("i64"),
                        sym("blk"),
                        vec![sym("-"), vec![sym("shl"), sym("nb"), 6], 8],
                        vec![sym("bswap64"), vec![sym("shl"), sym("mlen"), 3]]
                    ],
                    vec![
                        sym("if"),
                        vec![sym("=="), sym("shani"), 1],
                        vec![
                            sym("call-void"),
                            "rt_sha1_blocks_shani",
                            sym("st"),
                            vec![sym("ptr->i64"), sym("blk")],
                            sym("nb")
                        ],
                        vec![
                            sym("call-void"),
                            "rt_w1d_sha1_compress",
                            sym("st"),
                            vec![sym("ptr->i64"), sym("blk")],
                            sym("nb"),
                            sym("wp")
                        ]
                    ]
                ],
                vec![
                    sym("let"),
                    vec![vec![sym("o"), sym("ptr"), vec![sym("i64->ptr"), sym("op")]]],
                    vec![
                        sym("store"),
                        sym("i32"),
                        sym("o"),
                        0,
                        vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 0]]
                    ],
                    vec![
                        sym("store"),
                        sym("i32"),
                        sym("o"),
                        4,
                        vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 4]]
                    ],
                    vec![
                        sym("store"),
                        sym("i32"),
                        sym("o"),
                        8,
                        vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 8]]
                    ],
                    vec![
                        sym("store"),
                        sym("i32"),
                        sym("o"),
                        12,
                        vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 12]]
                    ],
                    vec![
                        sym("store"),
                        sym("i32"),
                        sym("o"),
                        16,
                        vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 16]]
                    ]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), sym("shani"), 1],
                    vec![
                        sym("progn"),
                        vec![sym("$x3"), sym("st"), 0, 0, 8, 0, 16, 0],
                        vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("blk")],
                        vec![
                            sym("if"),
                            vec![sym(">="), sym("rem"), 56],
                            vec![sym("call-void"), "rt_w1d_sha1_zero64", vec![sym("ptr+"), sym("blk"), 64]]
                        ]
                    ],
                    vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("scr"), 224]
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_sha1",
            vec![vec![sym("data"), sym("val")]],
            sym("->"),
            vec![sym("val")],
            vec![
                sym("$x9"),
                vec![sym("wd"), vec![sym("val->i64"), sym("data")]],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("and"), sym("wd"), 7], 2],
                    vec![sym("call-void"), "rt_err_not_str"],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("if"),
                    vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        vec![sym("+"), 1, vec![sym("shr"), vec![sym("$x6"), vec![sym("-"), sym("wd"), 2], 8], 6]]
                    ]
                ],
                vec![
                    sym("let*"),
                    vec![
                        vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 20]],
                        vec![
                            sym("$x2"),
                            sym("od"),
                            vec![sym("-"), vec![sym("val->i64"), sym("data")], 2],
                            sym("oo"),
                            vec![sym("-"), vec![sym("val->i64"), sym("out")], 2]
                        ]
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sha1_raw",
                        vec![sym("+"), sym("od"), 16],
                        vec![sym("$x6"), sym("od"), 8],
                        vec![sym("+"), sym("oo"), 16]
                    ],
                    vec![sym("ret"), sym("out")]
                ]
            ]
        ]
    ]
}

/// RFC 2104 HMAC-SHA1 raw driver and `bytes-hmac-sha1` builtin entrypoint.
// local
fn xa_air_rt_w1d_hmac_sha1_routines() -> Val {
    vec![vec![sym("routine"), "rt_w1d_hmac_sha1_raw", vec![vec![sym("$x7"), sym("kp"), sym("klen"), sym("mp"), sym("mlen"), sym("op")]], sym("->"), None, vec![sym("attrs"), sym("noguard")], vec![
        sym("let*"),
        vec![
            vec![
                sym("iv"),
                sym("ptr"),
                vec![sym("i64->ptr"), vec![sym("val->i64"), vec![sym("data"), "rt_d_sha1_iv"]]]
            ],
            vec![
                sym("hcp"),
                sym("ptr"),
                vec![sym("i64->ptr"), vec![sym("val->i64"), vec![sym("data"), "rt_d_hmac_consts"]]]
            ],
            vec![
                sym("$x2"),
                sym("shani"),
                vec![sym("call"), "rt_w1d_sha256_hw_flag"],
                sym("ip_c"),
                vec![sym("load"), sym("i64"), sym("hcp"), 0],
                sym("op_c"),
                vec![sym("load"), sym("i64"), sym("hcp"), 16]
            ],
            vec![sym("scr"), sym("ptr"), vec![sym("alloca"), 408]],
            vec![sym("st"), sym("ptr"), sym("scr")],
            vec![sym("wp"), sym("ptr"), vec![sym("ptr+"), sym("scr"), 24]],
            vec![sym("ipad"), sym("ptr"), vec![sym("ptr+"), sym("scr"), 88]],
            vec![sym("blk"), sym("ptr"), vec![sym("ptr+"), sym("scr"), 152]],
            vec![sym("opad"), sym("ptr"), vec![sym("ptr+"), sym("scr"), 280]],
            vec![sym("oblk"), sym("ptr"), vec![sym("ptr+"), sym("scr"), 344]],
            vec![
                sym("$x2"),
                sym("nfull"),
                vec![sym("shr"), sym("mlen"), 6],
                sym("rem"),
                vec![sym("and"), sym("mlen"), 63],
                sym("j"),
                0
            ]
        ],
        vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("ipad")],
        vec![
            sym("if"),
            vec![sym(">"), sym("klen"), 64],
            vec![
                sym("call-void"),
                "rt_w1d_sha1_raw",
                sym("kp"),
                sym("klen"),
                vec![sym("ptr->i64"), sym("ipad")]
            ],
            vec![
                sym("if"),
                vec![sym(">"), sym("klen"), 0],
                vec![sym("memcpy"), sym("ipad"), vec![sym("i64->ptr"), sym("kp")], sym("klen")]
            ]
        ],
        vec![
            sym("while"),
            vec![sym("<"), sym("j"), 64],
            vec![
                sym("$x9"),
                vec![sym("kw"), vec![sym("load"), sym("i64"), sym("ipad"), sym("j")]],
                vec![sym("store"), sym("i64"), sym("opad"), sym("j"), vec![sym("xor"), sym("kw"), sym("op_c")]],
                vec![sym("store"), sym("i64"), sym("ipad"), sym("j"), vec![sym("xor"), sym("kw"), sym("ip_c")]]
            ],
            vec![sym("$x23"), sym("j"), 8]
        ],
        vec![
            sym("$x3"),
            sym("st"),
            0,
            vec![sym("load"), sym("i64"), sym("iv"), 0],
            8,
            vec![sym("load"), sym("i64"), sym("iv"), 8]
        ],
        vec![sym("store"), sym("i32"), sym("st"), 16, vec![sym("load"), sym("i32"), sym("iv"), 16]],
        vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("blk")],
        vec![
            sym("if"),
            vec![sym(">="), sym("rem"), 56],
            vec![sym("call-void"), "rt_w1d_sha1_zero64", vec![sym("ptr+"), sym("blk"), 64]]
        ],
        vec![
            sym("if"),
            vec![sym(">"), sym("rem"), 0],
            vec![
                sym("memcpy"),
                sym("blk"),
                vec![sym("i64->ptr"), vec![sym("+"), sym("mp"), vec![sym("shl"), sym("nfull"), 6]]],
                sym("rem")
            ]
        ],
        vec![sym("$x4"), sym("blk"), sym("rem"), 128],
        vec![
            sym("$x9"),
            vec![sym("nb"), vec![sym("if"), vec![sym(">="), sym("rem"), 56], 2, 1]],
            vec![
                sym("store"),
                sym("i64"),
                sym("blk"),
                vec![sym("-"), vec![sym("shl"), sym("nb"), 6], 8],
                vec![sym("bswap64"), vec![sym("shl"), vec![sym("+"), sym("mlen"), 64], 3]]
            ],
            vec![
                sym("if"),
                vec![sym("=="), sym("shani"), 1],
                vec![
                    sym("$x13"),
                    sym("nfull"),
                    vec![
                        sym("call-void"),
                        "rt_sha1_blocks_shani",
                        sym("st"),
                        vec![sym("ptr->i64"), sym("ipad")],
                        vec![sym("+"), sym("nb"), 1]
                    ],
                    vec![
                        sym("progn"),
                        vec![sym("call-void"), "rt_sha1_blocks_shani", sym("st"), vec![sym("ptr->i64"), sym("ipad")], 1],
                        vec![sym("call-void"), "rt_sha1_blocks_shani", sym("st"), sym("mp"), sym("nfull")],
                        vec![
                            sym("call-void"),
                            "rt_sha1_blocks_shani",
                            sym("st"),
                            vec![sym("ptr->i64"), sym("blk")],
                            sym("nb")
                        ]
                    ]
                ],
                vec![
                    sym("progn"),
                    vec![
                        sym("call-void"),
                        "rt_w1d_sha1_compress",
                        sym("st"),
                        vec![sym("ptr->i64"), sym("ipad")],
                        1,
                        sym("wp")
                    ],
                    vec![
                        sym("if"),
                        vec![sym(">"), sym("nfull"), 0],
                        vec![sym("call-void"), "rt_w1d_sha1_compress", sym("st"), sym("mp"), sym("nfull"), sym("wp")]
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sha1_compress",
                        sym("st"),
                        vec![sym("ptr->i64"), sym("blk")],
                        sym("nb"),
                        sym("wp")
                    ]
                ]
            ]
        ],
        vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("oblk")],
        vec![
            sym("store"),
            sym("i32"),
            sym("oblk"),
            0,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 0]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("oblk"),
            4,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 4]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("oblk"),
            8,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 8]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("oblk"),
            12,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 12]]
        ],
        vec![
            sym("store"),
            sym("i32"),
            sym("oblk"),
            16,
            vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 16]]
        ],
        vec![sym("$x4"), sym("oblk"), 20, 128],
        vec![sym("store"), sym("i64"), sym("oblk"), 56, vec![sym("bswap64"), 672]],
        vec![
            sym("$x3"),
            sym("st"),
            0,
            vec![sym("load"), sym("i64"), sym("iv"), 0],
            8,
            vec![sym("load"), sym("i64"), sym("iv"), 8]
        ],
        vec![sym("store"), sym("i32"), sym("st"), 16, vec![sym("load"), sym("i32"), sym("iv"), 16]],
        vec![
            sym("if"),
            vec![sym("=="), sym("shani"), 1],
            vec![sym("call-void"), "rt_sha1_blocks_shani", sym("st"), vec![sym("ptr->i64"), sym("opad")], 2],
            vec![
                sym("call-void"),
                "rt_w1d_sha1_compress",
                sym("st"),
                vec![sym("ptr->i64"), sym("opad")],
                2,
                sym("wp")
            ]
        ],
        vec![
            sym("let"),
            vec![vec![sym("o"), sym("ptr"), vec![sym("i64->ptr"), sym("op")]]],
            vec![
                sym("store"),
                sym("i32"),
                sym("o"),
                0,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 0]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("o"),
                4,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 4]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("o"),
                8,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 8]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("o"),
                12,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 12]]
            ],
            vec![
                sym("store"),
                sym("i32"),
                sym("o"),
                16,
                vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("st"), 16]]
            ]
        ],
        vec![
            sym("if"),
            vec![sym("=="), sym("shani"), 1],
            vec![
                sym("progn"),
                vec![sym("$x3"), sym("st"), 0, 0, 8, 0, 16, 0],
                vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("ipad")],
                vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("blk")],
                vec![
                    sym("if"),
                    vec![sym(">="), sym("rem"), 56],
                    vec![sym("call-void"), "rt_w1d_sha1_zero64", vec![sym("ptr+"), sym("blk"), 64]]
                ],
                vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("opad")],
                vec![sym("call-void"), "rt_w1d_sha1_zero64", sym("oblk")]
            ],
            vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("scr"), 408]
        ]
    ]], vec![
        sym("routine"),
        "rt_b_bytes_hmac_sha1",
        vec![vec![sym("key"), sym("val")], vec![sym("msg"), sym("val")]],
        sym("->"),
        vec![sym("val")],
        vec![
            sym("$x9"),
            vec![sym("wk"), vec![sym("val->i64"), sym("key")], sym("wm"), vec![sym("val->i64"), sym("msg")]],
            vec![
                sym("$x11"),
                vec![
                    sym("or"),
                    vec![sym("!="), vec![sym("and"), sym("wk"), 7], 2],
                    vec![sym("!="), vec![sym("and"), sym("wm"), 7], 2]
                ],
                vec![sym("call-void"), "rt_err_not_str"],
                vec![sym("ret"), vec![None]]
            ],
            vec![
                sym("if"),
                vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                vec![
                    sym("$x8"),
                    vec![
                        sym("klen0"),
                        vec![sym("$x6"), vec![sym("-"), sym("wk"), 2], 8],
                        sym("mlen0"),
                        vec![sym("$x6"), vec![sym("-"), sym("wm"), 2], 8],
                        sym("kcost"),
                        vec![sym("select"), vec![sym(">"), sym("klen0"), 64], sym("klen0"), 0]
                    ],
                    vec![
                        sym("call-void"),
                        "rt_w1d_sb_charge",
                        vec![sym("+"), 2, vec![sym("shr"), vec![sym("+"), sym("kcost"), sym("mlen0")], 6]]
                    ]
                ]
            ],
            vec![
                sym("let*"),
                vec![
                    vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 20]],
                    vec![
                        sym("$x2"),
                        sym("ok"),
                        vec![sym("-"), vec![sym("val->i64"), sym("key")], 2],
                        sym("om"),
                        vec![sym("-"), vec![sym("val->i64"), sym("msg")], 2],
                        sym("oo"),
                        vec![sym("-"), vec![sym("val->i64"), sym("out")], 2]
                    ]
                ],
                vec![
                    sym("call-void"),
                    "rt_w1d_hmac_sha1_raw",
                    vec![sym("+"), sym("ok"), 16],
                    vec![sym("$x6"), sym("ok"), 8],
                    vec![sym("+"), sym("om"), 16],
                    vec![sym("$x6"), sym("om"), 8],
                    vec![sym("+"), sym("oo"), 16]
                ],
                vec![sym("ret"), sym("out")]
            ]
        ]
    ]]
}

/// Generated routine `rt_w1d_aes_dec_planes(rkp, nr, pl)`: constant-time 4-block bitsliced AES decryption in place.
// local
fn xa_air_rt_w1d_aes_dec_planes_routine() -> Val {
    vec![sym("routine"), "rt_w1d_aes_dec_planes", vec![vec![sym("rkp"), sym("ptr")], vec![sym("nr"), sym("i64")], vec![sym("pl"), sym("ptr")]], sym("->"), None, vec![sym("attrs"), sym("noguard")], vec![sym("let*"), vec![
        vec![sym("top"), sym("i64"), vec![sym("shl"), sym("nr"), 6]],
        vec![sym("r"), sym("i64"), vec![sym("-"), sym("nr"), 1]]
    ], vec![
        sym("$x9"),
        vec![sym("j"), 0],
        vec![
            sym("while"),
            vec![sym("<"), sym("j"), 64],
            vec![
                sym("store"),
                sym("i64"),
                sym("pl"),
                sym("j"),
                vec![
                    sym("xor"),
                    vec![sym("load"), sym("i64"), sym("pl"), sym("j")],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("top"), sym("j")]]
                ]
            ],
            vec![sym("$x23"), sym("j"), 8]
        ]
    ], vec![sym("while"), vec![sym(">="), sym("r"), 0], vec![sym("let*"), vec![
        vec![sym("ro"), sym("i64"), vec![sym("shl"), sym("r"), 6]],
        vec![
            sym("q0"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 0], 0)
        ],
        vec![
            sym("q1"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 8], 0)
        ],
        vec![
            sym("q2"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 16], 0)
        ],
        vec![
            sym("q3"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 24], 0)
        ],
        vec![
            sym("q4"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 32], 0)
        ],
        vec![
            sym("q5"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 40], 0)
        ],
        vec![
            sym("q6"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 48], 0)
        ],
        vec![
            sym("q7"),
            sym("i64"),
            xa_air_rt_w1d_aes_rot_call(vec![sym("load"), sym("i64"), sym("pl"), 56], 0)
        ]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        0,
        vec![sym("xor"), vec![sym("xor"), sym("q7"), sym("q5")], vec![sym("xor"), sym("q2"), -1]]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        8,
        vec![sym("xor"), vec![sym("xor"), sym("q0"), sym("q6")], sym("q3")]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        16,
        vec![sym("xor"), vec![sym("xor"), sym("q1"), sym("q7")], vec![sym("xor"), sym("q4"), -1]]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        24,
        vec![sym("xor"), vec![sym("xor"), sym("q2"), sym("q0")], sym("q5")]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        32,
        vec![sym("xor"), vec![sym("xor"), sym("q3"), sym("q1")], sym("q6")]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        40,
        vec![sym("xor"), vec![sym("xor"), sym("q4"), sym("q2")], sym("q7")]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        48,
        vec![sym("xor"), vec![sym("xor"), sym("q5"), sym("q3")], sym("q0")]
    ], vec![
        sym("store"),
        sym("i64"),
        sym("pl"),
        56,
        vec![sym("xor"), vec![sym("xor"), sym("q6"), sym("q4")], sym("q1")]
    ], vec![sym("call-void"), "rt_w1d_aes_bp_sbox_planes", sym("pl"), -1], vec![
        sym("let*"),
        vec![
            vec![sym("s0"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 0]],
            vec![sym("s1"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 8]],
            vec![sym("s2"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 16]],
            vec![sym("s3"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 24]],
            vec![sym("s4"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 32]],
            vec![sym("s5"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 40]],
            vec![sym("s6"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 48]],
            vec![sym("s7"), sym("i64"), vec![sym("load"), sym("i64"), sym("pl"), 56]],
            vec![
                sym("c0"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s7"), sym("s5")], vec![sym("xor"), sym("s2"), -1]],
                    vec![sym("load"), sym("i64"), sym("rkp"), sym("ro")]
                ]
            ],
            vec![
                sym("c1"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s0"), sym("s6")], sym("s3")],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("ro"), 8]]
                ]
            ],
            vec![
                sym("c2"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s1"), sym("s7")], vec![sym("xor"), sym("s4"), -1]],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("ro"), 16]]
                ]
            ],
            vec![
                sym("c3"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s2"), sym("s0")], sym("s5")],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("ro"), 24]]
                ]
            ],
            vec![
                sym("c4"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s3"), sym("s1")], sym("s6")],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("ro"), 32]]
                ]
            ],
            vec![
                sym("c5"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s4"), sym("s2")], sym("s7")],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("ro"), 40]]
                ]
            ],
            vec![
                sym("c6"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s5"), sym("s3")], sym("s0")],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("ro"), 48]]
                ]
            ],
            vec![
                sym("c7"),
                sym("i64"),
                vec![
                    sym("xor"),
                    vec![sym("xor"), vec![sym("xor"), sym("s6"), sym("s4")], sym("s1")],
                    vec![sym("load"), sym("i64"), sym("rkp"), vec![sym("+"), sym("ro"), 56]]
                ]
            ]
        ],
        vec![
            sym("if"),
            vec![sym(">"), sym("r"), 0],
            vec![
                sym("let*"),
                vec![
                    vec![sym("d0"), sym("i64"), vec![sym("xor"), sym("c0"), xa_air_rt_w1d_aes_rot_call(sym("c0"), 2)]],
                    vec![sym("d1"), sym("i64"), vec![sym("xor"), sym("c1"), xa_air_rt_w1d_aes_rot_call(sym("c1"), 2)]],
                    vec![sym("d2"), sym("i64"), vec![sym("xor"), sym("c2"), xa_air_rt_w1d_aes_rot_call(sym("c2"), 2)]],
                    vec![sym("d3"), sym("i64"), vec![sym("xor"), sym("c3"), xa_air_rt_w1d_aes_rot_call(sym("c3"), 2)]],
                    vec![sym("d4"), sym("i64"), vec![sym("xor"), sym("c4"), xa_air_rt_w1d_aes_rot_call(sym("c4"), 2)]],
                    vec![sym("d5"), sym("i64"), vec![sym("xor"), sym("c5"), xa_air_rt_w1d_aes_rot_call(sym("c5"), 2)]],
                    vec![sym("d6"), sym("i64"), vec![sym("xor"), sym("c6"), xa_air_rt_w1d_aes_rot_call(sym("c6"), 2)]],
                    vec![sym("d7"), sym("i64"), vec![sym("xor"), sym("c7"), xa_air_rt_w1d_aes_rot_call(sym("c7"), 2)]],
                    vec![sym("b0"), sym("i64"), vec![sym("xor"), sym("c0"), sym("d6")]],
                    vec![sym("b1"), sym("i64"), vec![sym("xor"), sym("c1"), vec![sym("xor"), sym("d7"), sym("d6")]]],
                    vec![sym("b2"), sym("i64"), vec![sym("xor"), sym("c2"), vec![sym("xor"), sym("d0"), sym("d7")]]],
                    vec![sym("b3"), sym("i64"), vec![sym("xor"), sym("c3"), vec![sym("xor"), sym("d1"), sym("d6")]]],
                    vec![
                        sym("b4"),
                        sym("i64"),
                        vec![sym("xor"), sym("c4"), vec![sym("xor"), vec![sym("xor"), sym("d2"), sym("d7")], sym("d6")]]
                    ],
                    vec![sym("b5"), sym("i64"), vec![sym("xor"), sym("c5"), vec![sym("xor"), sym("d3"), sym("d7")]]],
                    vec![sym("b6"), sym("i64"), vec![sym("xor"), sym("c6"), sym("d4")]],
                    vec![sym("b7"), sym("i64"), vec![sym("xor"), sym("c7"), sym("d5")]],
                    vec![sym("v0"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b0"), 1)],
                    vec![sym("v1"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b1"), 1)],
                    vec![sym("v2"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b2"), 1)],
                    vec![sym("v3"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b3"), 1)],
                    vec![sym("v4"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b4"), 1)],
                    vec![sym("v5"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b5"), 1)],
                    vec![sym("v6"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b6"), 1)],
                    vec![sym("v7"), sym("i64"), xa_air_rt_w1d_aes_rot_call(sym("b7"), 1)],
                    vec![sym("t0"), sym("i64"), vec![sym("xor"), sym("b0"), sym("v0")]],
                    vec![sym("t1"), sym("i64"), vec![sym("xor"), sym("b1"), sym("v1")]],
                    vec![sym("t2"), sym("i64"), vec![sym("xor"), sym("b2"), sym("v2")]],
                    vec![sym("t3"), sym("i64"), vec![sym("xor"), sym("b3"), sym("v3")]],
                    vec![sym("t4"), sym("i64"), vec![sym("xor"), sym("b4"), sym("v4")]],
                    vec![sym("t5"), sym("i64"), vec![sym("xor"), sym("b5"), sym("v5")]],
                    vec![sym("t6"), sym("i64"), vec![sym("xor"), sym("b6"), sym("v6")]],
                    vec![sym("t7"), sym("i64"), vec![sym("xor"), sym("b7"), sym("v7")]]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    0,
                    vec![sym("xor"), vec![sym("xor"), sym("t7"), sym("v0")], xa_air_rt_w1d_aes_rot_call(sym("t0"), 2)]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    8,
                    vec![
                        sym("xor"),
                        vec![sym("xor"), vec![sym("xor"), sym("t0"), sym("t7")], sym("v1")],
                        xa_air_rt_w1d_aes_rot_call(sym("t1"), 2)
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    16,
                    vec![sym("xor"), vec![sym("xor"), sym("t1"), sym("v2")], xa_air_rt_w1d_aes_rot_call(sym("t2"), 2)]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    24,
                    vec![
                        sym("xor"),
                        vec![sym("xor"), vec![sym("xor"), sym("t2"), sym("t7")], sym("v3")],
                        xa_air_rt_w1d_aes_rot_call(sym("t3"), 2)
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    32,
                    vec![
                        sym("xor"),
                        vec![sym("xor"), vec![sym("xor"), sym("t3"), sym("t7")], sym("v4")],
                        xa_air_rt_w1d_aes_rot_call(sym("t4"), 2)
                    ]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    40,
                    vec![sym("xor"), vec![sym("xor"), sym("t4"), sym("v5")], xa_air_rt_w1d_aes_rot_call(sym("t5"), 2)]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    48,
                    vec![sym("xor"), vec![sym("xor"), sym("t5"), sym("v6")], xa_air_rt_w1d_aes_rot_call(sym("t6"), 2)]
                ],
                vec![
                    sym("store"),
                    sym("i64"),
                    sym("pl"),
                    56,
                    vec![sym("xor"), vec![sym("xor"), sym("t6"), sym("v7")], xa_air_rt_w1d_aes_rot_call(sym("t7"), 2)]
                ]
            ],
            vec![
                sym("progn"),
                vec![sym("store"), sym("i64"), sym("pl"), 0, sym("c0")],
                vec![sym("store"), sym("i64"), sym("pl"), 8, sym("c1")],
                vec![sym("store"), sym("i64"), sym("pl"), 16, sym("c2")],
                vec![sym("store"), sym("i64"), sym("pl"), 24, sym("c3")],
                vec![sym("store"), sym("i64"), sym("pl"), 32, sym("c4")],
                vec![sym("store"), sym("i64"), sym("pl"), 40, sym("c5")],
                vec![sym("store"), sym("i64"), sym("pl"), 48, sym("c6")],
                vec![sym("store"), sym("i64"), sym("pl"), 56, sym("c7")]
            ]
        ]
    ]], vec![sym("set!"), sym("r"), vec![sym("-"), sym("r"), 1]]]]]
}

/// Portable constant-time bitsliced AES-128/256 inverse block cipher and ECB builtins.
// local
fn xa_air_rt_w1d_aes_blk_sw() -> Val {
    cons(
        xa_air_rt_w1d_aes_dec_planes_routine(),
        vec![
            vec![
                sym("routine"),
                "rt_w1d_aes_dec_sw",
                vec![vec![sym("rk"), sym("ptr")], vec![sym("$x7"), sym("nr"), sym("inp"), sym("outp")]],
                sym("->"),
                None,
                vec![sym("attrs"), sym("noguard")],
                vec![
                    sym("let"),
                    vec![
                        vec![sym("rkp"), sym("ptr"), vec![sym("alloca"), 960]],
                        vec![sym("pl"), sym("ptr"), vec![sym("alloca"), 64]]
                    ],
                    vec![sym("call-void"), "rt_w1d_aes_pack_rk", sym("rk"), sym("nr"), sym("rkp")],
                    vec![sym("call-void"), "rt_w1d_aes_pack1", sym("inp"), sym("pl"), 0],
                    vec![sym("call-void"), "rt_w1d_aes_dec_planes", sym("rkp"), sym("nr"), sym("pl")],
                    vec![sym("call-void"), "rt_w1d_aes_unpack1", sym("pl"), 0, sym("outp")],
                    vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("pl"), 64],
                    vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rkp"), 960]
                ]
            ],
            vec![
                sym("routine"),
                "rt_w1d_aes_ecb_dec_sw_run",
                vec![vec![sym("$x7"), sym("kp"), sym("nr"), sym("bp"), sym("op")]],
                sym("->"),
                None,
                vec![sym("attrs"), sym("noguard"), sym("noinline")],
                vec![
                    sym("let"),
                    vec![vec![sym("rk"), sym("ptr"), vec![sym("alloca"), 240]]],
                    vec![
                        sym("if"),
                        vec![sym("=="), sym("nr"), 14],
                        vec![sym("call-void"), "rt_w1d_aes256_expand_sw", sym("kp"), sym("rk")],
                        vec![sym("call-void"), "rt_w1d_aes128_expand_sw", sym("kp"), sym("rk")]
                    ],
                    vec![sym("call-void"), "rt_w1d_aes_dec_sw", sym("rk"), sym("nr"), sym("bp"), sym("op")],
                    vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rk"), 240]
                ]
            ],
            vec![
                sym("routine"),
                "rt_w1d_aes_ecb_op",
                vec![
                    vec![sym("key"), sym("val")],
                    vec![sym("blk"), sym("val")],
                    vec![sym("$x7"), sym("klen"), sym("isdec")]
                ],
                sym("->"),
                vec![sym("val")],
                vec![
                    sym("$x9"),
                    vec![sym("wk"), vec![sym("val->i64"), sym("key")], sym("wb"), vec![sym("val->i64"), sym("blk")]],
                    vec![
                        sym("$x11"),
                        vec![
                            sym("or"),
                            vec![sym("!="), vec![sym("and"), sym("wk"), 7], 2],
                            vec![sym("!="), vec![sym("and"), sym("wb"), 7], 2]
                        ],
                        vec![sym("call-void"), "rt_err_not_str"],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("!="), vec![sym("$x6"), vec![sym("-"), sym("wk"), 2], 8], sym("klen")],
                        vec![
                            sym("$x13"),
                            sym("isdec"),
                            vec![
                                sym("if"),
                                vec![sym("=="), sym("klen"), 32],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes256_ecb_bad_key"]],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aead_bad_key"]]
                            ],
                            vec![
                                sym("if"),
                                vec![sym("=="), sym("klen"), 32],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes256_dec_bad_key"]],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes128_dec_bad_key"]]
                            ]
                        ],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("!="), vec![sym("$x6"), vec![sym("-"), sym("wb"), 2], 8], 16],
                        vec![
                            sym("$x13"),
                            sym("isdec"),
                            vec![
                                sym("if"),
                                vec![sym("=="), sym("klen"), 32],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes256_ecb_bad_blk"]],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aead_bad_blk"]]
                            ],
                            vec![
                                sym("if"),
                                vec![sym("=="), sym("klen"), 32],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes256_dec_bad_blk"]],
                                vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes128_dec_bad_blk"]]
                            ]
                        ],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("if"),
                        vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                        vec![sym("call-void"), "rt_w1d_sb_charge", 1]
                    ],
                    vec![
                        sym("let*"),
                        vec![
                            vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 16]],
                            vec![
                                sym("$x2"),
                                sym("kp"),
                                vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("key")], 2], 16],
                                sym("bp"),
                                vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("blk")], 2], 16],
                                sym("op"),
                                vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("out")], 2], 16],
                                sym("nr"),
                                vec![sym("if"), vec![sym("=="), sym("klen"), 32], 14, 10],
                                sym("fl"),
                                vec![sym("call"), "rt_w1d_aead_hw_flags"]
                            ]
                        ],
                        vec![
                            sym("$x12"),
                            vec![sym("and"), sym("fl"), 2],
                            vec![
                                sym("let"),
                                vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]]],
                                vec![
                                    sym("$x3"),
                                    sym("ctx"),
                                    0,
                                    sym("kp"),
                                    8,
                                    sym("bp"),
                                    16,
                                    sym("op"),
                                    24,
                                    sym("nr"),
                                    32,
                                    sym("isdec")
                                ],
                                vec![sym("call"), "rt_aead_aes_ecb_hw", vec![sym("ptr->i64"), sym("ctx")]]
                            ],
                            vec![
                                sym("progn"),
                                vec![
                                    sym("$x12"),
                                    sym("isdec"),
                                    vec![sym("call-void"), "rt_w1d_aes_ecb_dec_sw_run", sym("kp"), sym("nr"), sym("bp"), sym("op")],
                                    vec![sym("call-void"), "rt_w1d_aes_ecb_enc_sw_run", sym("kp"), sym("nr"), sym("bp"), sym("op")]
                                ],
                                vec![sym("call-void"), "rt_w1d_aes_scrub_stack"]
                            ]
                        ],
                        vec![sym("ret"), sym("out")]
                    ]
                ]
            ],
            vec![
                sym("routine"),
                "rt_b_bytes_aes256_ecb_block",
                vec![vec![sym("key"), sym("val")], vec![sym("blk"), sym("val")]],
                sym("->"),
                vec![sym("val")],
                vec![sym("tailcall"), "rt_w1d_aes_ecb_op", sym("key"), sym("blk"), 32, 0]
            ],
            vec![
                sym("routine"),
                "rt_b_bytes_aes128_ecb_decrypt_block",
                vec![vec![sym("key"), sym("val")], vec![sym("blk"), sym("val")]],
                sym("->"),
                vec![sym("val")],
                vec![sym("tailcall"), "rt_w1d_aes_ecb_op", sym("key"), sym("blk"), 16, 1]
            ],
            vec![
                sym("routine"),
                "rt_b_bytes_aes256_ecb_decrypt_block",
                vec![vec![sym("key"), sym("val")], vec![sym("blk"), sym("val")]],
                sym("->"),
                vec![sym("val")],
                vec![sym("tailcall"), "rt_w1d_aes_ecb_op", sym("key"), sym("blk"), 32, 1]
            ]
        ]
    )
}

/// AES-128 CBC-MAC and AES-128 CTR32BE runtime builtins (`bytes-aes128-cbc-mac`, `bytes-aes128-ctr32be`).
// local
fn xa_air_rt_w1d_aes_mode_builtins() -> Val {
    vec![
        vec![
            sym("routine"),
            "rt_w1d_aes_cbcmac_sw_run",
            vec![vec![sym("$x7"), sym("kp"), sym("bp"), sym("blen"), sym("op")]],
            sym("->"),
            None,
            vec![sym("attrs"), sym("noguard"), sym("noinline")],
            vec![
                sym("let"),
                vec![
                    vec![sym("optr"), sym("ptr"), vec![sym("i64->ptr"), sym("op")]],
                    vec![sym("rk"), sym("ptr"), vec![sym("alloca"), 176]],
                    vec![sym("rkp"), sym("ptr"), vec![sym("alloca"), 704]],
                    vec![sym("pl"), sym("ptr"), vec![sym("alloca"), 64]],
                    vec![sym("tmp"), sym("ptr"), vec![sym("alloca"), 16]],
                    vec![sym("pos"), sym("i64"), 0]
                ],
                vec![sym("call-void"), "rt_w1d_aes128_expand_sw", sym("kp"), sym("rk")],
                vec![sym("call-void"), "rt_w1d_aes_pack_rk", sym("rk"), 10, sym("rkp")],
                vec![
                    sym("while"),
                    vec![sym("<"), sym("pos"), sym("blen")],
                    vec![
                        sym("let"),
                        vec![vec![sym("cur"), sym("ptr"), vec![sym("i64->ptr"), vec![sym("+"), sym("bp"), sym("pos")]]]],
                        vec![
                            sym("$x3"),
                            sym("tmp"),
                            0,
                            vec![
                                sym("xor"),
                                vec![sym("load"), sym("i64"), sym("optr"), 0],
                                vec![sym("load"), sym("i64"), sym("cur"), 0]
                            ],
                            8,
                            vec![
                                sym("xor"),
                                vec![sym("load"), sym("i64"), sym("optr"), 8],
                                vec![sym("load"), sym("i64"), sym("cur"), 8]
                            ]
                        ],
                        vec![sym("call-void"), "rt_w1d_aes_pack1", vec![sym("ptr->i64"), sym("tmp")], sym("pl"), 0],
                        vec![sym("call-void"), "rt_w1d_aes_enc_planes", sym("rkp"), 10, sym("pl")],
                        vec![sym("call-void"), "rt_w1d_aes_unpack1", sym("pl"), 0, sym("op")]
                    ],
                    vec![sym("$x23"), sym("pos"), 16]
                ],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("tmp"), 16],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("pl"), 64],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rkp"), 704],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rk"), 176]
            ]
        ],
        vec![
            sym("routine"),
            "rt_w1d_aes_ctr_sw_run",
            vec![vec![sym("$x7"), sym("kp"), sym("ivp"), sym("dp"), sym("dlen"), sym("op")]],
            sym("->"),
            None,
            vec![sym("attrs"), sym("noguard"), sym("noinline")],
            vec![
                sym("let"),
                vec![
                    vec![sym("rk"), sym("ptr"), vec![sym("alloca"), 176]],
                    vec![sym("rkp"), sym("ptr"), vec![sym("alloca"), 704]],
                    vec![sym("pl"), sym("ptr"), vec![sym("alloca"), 64]],
                    vec![sym("ctr"), sym("ptr"), vec![sym("alloca"), 16]],
                    vec![sym("ks"), sym("ptr"), vec![sym("alloca"), 64]],
                    vec![sym("pos"), sym("i64"), 0]
                ],
                vec![sym("call-void"), "rt_w1d_aes128_expand_sw", sym("kp"), sym("rk")],
                vec![sym("call-void"), "rt_w1d_aes_pack_rk", sym("rk"), 10, sym("rkp")],
                vec![sym("memcpy"), sym("ctr"), vec![sym("i64->ptr"), sym("ivp")], 16],
                vec![
                    sym("while"),
                    vec![sym("<"), sym("pos"), sym("dlen")],
                    vec![
                        sym("$x8"),
                        vec![
                            sym("rem"),
                            vec![sym("-"), sym("dlen"), sym("pos")],
                            sym("nb0"),
                            vec![sym("shr"), vec![sym("+"), sym("rem"), 15], 4],
                            sym("nb"),
                            vec![sym("if"), vec![sym(">"), sym("nb0"), 4], 4, sym("nb0")],
                            sym("l"),
                            0
                        ],
                        vec![
                            sym("while"),
                            vec![sym("<"), sym("l"), sym("nb")],
                            vec![
                                sym("call-void"),
                                "rt_w1d_aes_pack1",
                                vec![sym("ptr->i64"), sym("ctr")],
                                sym("pl"),
                                vec![sym("shl"), sym("l"), 4]
                            ],
                            vec![
                                sym("store"),
                                sym("i32"),
                                sym("ctr"),
                                12,
                                vec![
                                    sym("bswap32"),
                                    vec![
                                        sym("trunc"),
                                        sym("i32"),
                                        vec![
                                            sym("+"),
                                            vec![sym("zext"), sym("i64"), vec![sym("bswap32"), vec![sym("load"), sym("i32"), sym("ctr"), 12]]],
                                            1
                                        ]
                                    ]
                                ]
                            ],
                            vec![sym("$x23"), sym("l"), 1]
                        ],
                        vec![sym("call-void"), "rt_w1d_aes_enc_planes", sym("rkp"), 10, sym("pl")],
                        vec![sym("set!"), sym("l"), 0],
                        vec![
                            sym("while"),
                            vec![sym("<"), sym("l"), sym("nb")],
                            vec![
                                sym("call-void"),
                                "rt_w1d_aes_unpack1",
                                sym("pl"),
                                vec![sym("shl"), sym("l"), 4],
                                vec![sym("+"), vec![sym("ptr->i64"), sym("ks")], vec![sym("shl"), sym("l"), 4]]
                            ],
                            vec![sym("$x23"), sym("l"), 1]
                        ],
                        vec![
                            sym("$x9"),
                            vec![sym("chunk"), vec![sym("if"), vec![sym(">="), sym("rem"), 64], 64, sym("rem")], sym("j"), 0],
                            vec![
                                sym("while"),
                                vec![sym("<="), vec![sym("+"), sym("j"), 8], sym("chunk")],
                                vec![
                                    sym("store"),
                                    sym("i64"),
                                    vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("+"), sym("pos"), sym("j")]]],
                                    0,
                                    vec![
                                        sym("xor"),
                                        vec![sym("$x6"), vec![sym("+"), sym("dp"), vec![sym("+"), sym("pos"), sym("j")]], 0],
                                        vec![sym("load"), sym("i64"), sym("ks"), sym("j")]
                                    ]
                                ],
                                vec![sym("$x23"), sym("j"), 8]
                            ],
                            vec![
                                sym("while"),
                                vec![sym("<"), sym("j"), sym("chunk")],
                                vec![
                                    sym("$x4"),
                                    vec![sym("i64->ptr"), vec![sym("+"), sym("op"), vec![sym("+"), sym("pos"), sym("j")]]],
                                    0,
                                    vec![
                                        sym("xor"),
                                        vec![
                                            sym("$x5"),
                                            vec![sym("i64->ptr"), vec![sym("+"), sym("dp"), vec![sym("+"), sym("pos"), sym("j")]]],
                                            0
                                        ],
                                        vec![sym("$x5"), sym("ks"), sym("j")]
                                    ]
                                ],
                                vec![sym("$x23"), sym("j"), 1]
                            ],
                            vec![sym("$x23"), sym("pos"), sym("chunk")]
                        ]
                    ]
                ],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("ctr"), 16],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("ks"), 64],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("pl"), 64],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rkp"), 704],
                vec![sym("call-void"), "rt_w1d_aead_zero_buf", sym("rk"), 176]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_aes128_cbc_mac",
            vec![vec![sym("key"), sym("val")], vec![sym("iv"), sym("val")], vec![sym("blks"), sym("val")]],
            sym("->"),
            vec![sym("val")],
            vec![
                sym("$x9"),
                vec![
                    sym("wk"),
                    vec![sym("val->i64"), sym("key")],
                    sym("wi"),
                    vec![sym("val->i64"), sym("iv")],
                    sym("wb"),
                    vec![sym("val->i64"), sym("blks")]
                ],
                vec![
                    sym("$x11"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("wk"), 7], 2],
                        vec![
                            sym("or"),
                            vec![sym("!="), vec![sym("and"), sym("wi"), 7], 2],
                            vec![sym("!="), vec![sym("and"), sym("wb"), 7], 2]
                        ]
                    ],
                    vec![sym("call-void"), "rt_err_not_str"],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("$x6"), vec![sym("-"), sym("wk"), 2], 8], 16],
                    vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes128_cbc_bad_key"]],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x9"),
                    vec![
                        sym("ilen"),
                        vec![sym("$x6"), vec![sym("-"), sym("wi"), 2], 8],
                        sym("blen"),
                        vec![sym("$x6"), vec![sym("-"), sym("wb"), 2], 8]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("!="), sym("ilen"), 16],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes128_cbc_bad_iv"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("$x11"),
                        vec![sym("!="), vec![sym("and"), sym("blen"), 15], 0],
                        vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes128_cbc_bad_blks"]],
                        vec![sym("ret"), vec![None]]
                    ],
                    vec![
                        sym("$x9"),
                        vec![sym("nblks"), vec![sym("shr"), sym("blen"), 4]],
                        vec![
                            sym("if"),
                            vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                            vec![sym("call-void"), "rt_w1d_sb_charge", vec![sym("+"), 1, sym("nblks")]]
                        ],
                        vec![
                            sym("let*"),
                            vec![
                                vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc", 16]],
                                vec![
                                    sym("$x2"),
                                    sym("kp"),
                                    vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("key")], 2], 16],
                                    sym("ivp"),
                                    vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("iv")], 2], 16],
                                    sym("bp"),
                                    vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("blks")], 2], 16],
                                    sym("op"),
                                    vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("out")], 2], 16],
                                    sym("fl"),
                                    vec![sym("call"), "rt_w1d_aead_hw_flags"]
                                ]
                            ],
                            vec![
                                sym("$x12"),
                                vec![sym("and"), sym("fl"), 2],
                                vec![
                                    sym("let"),
                                    vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]]],
                                    vec![
                                        sym("$x3"),
                                        sym("ctx"),
                                        0,
                                        sym("kp"),
                                        8,
                                        sym("ivp"),
                                        16,
                                        sym("bp"),
                                        24,
                                        sym("nblks"),
                                        32,
                                        sym("op")
                                    ],
                                    vec![sym("call"), "rt_aead_aes128_cbcmac_hw", vec![sym("ptr->i64"), sym("ctx")]]
                                ],
                                vec![
                                    sym("progn"),
                                    vec![sym("memcpy"), vec![sym("i64->ptr"), sym("op")], vec![sym("i64->ptr"), sym("ivp")], 16],
                                    vec![
                                        sym("$x11"),
                                        vec![sym(">"), sym("nblks"), 0],
                                        vec![sym("call-void"), "rt_w1d_aes_cbcmac_sw_run", sym("kp"), sym("bp"), sym("blen"), sym("op")],
                                        vec![sym("call-void"), "rt_w1d_aes_scrub_stack"]
                                    ]
                                ]
                            ],
                            vec![sym("ret"), sym("out")]
                        ]
                    ]
                ]
            ]
        ],
        vec![
            sym("routine"),
            "rt_b_bytes_aes128_ctr32be",
            vec![vec![sym("key"), sym("val")], vec![sym("iv"), sym("val")], vec![sym("data"), sym("val")]],
            sym("->"),
            vec![sym("val")],
            vec![
                sym("$x9"),
                vec![
                    sym("wk"),
                    vec![sym("val->i64"), sym("key")],
                    sym("wi"),
                    vec![sym("val->i64"), sym("iv")],
                    sym("wd"),
                    vec![sym("val->i64"), sym("data")]
                ],
                vec![
                    sym("$x11"),
                    vec![
                        sym("or"),
                        vec![sym("!="), vec![sym("and"), sym("wk"), 7], 2],
                        vec![
                            sym("or"),
                            vec![sym("!="), vec![sym("and"), sym("wi"), 7], 2],
                            vec![sym("!="), vec![sym("and"), sym("wd"), 7], 2]
                        ]
                    ],
                    vec![sym("call-void"), "rt_err_not_str"],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("$x6"), vec![sym("-"), sym("wk"), 2], 8], 16],
                    vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes128_ctr_bad_key"]],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x11"),
                    vec![sym("!="), vec![sym("$x6"), vec![sym("-"), sym("wi"), 2], 8], 16],
                    vec![sym("call-void"), "rt_fatal_str", vec![sym("data"), "rt_d_aes128_ctr_bad_iv"]],
                    vec![sym("ret"), vec![None]]
                ],
                vec![
                    sym("$x9"),
                    vec![sym("dlen"), vec![sym("$x6"), vec![sym("-"), sym("wd"), 2], 8]],
                    vec![
                        sym("if"),
                        vec![sym("=="), vec![sym("tc-load"), sym("sandbox")], 2],
                        vec![sym("call-void"), "rt_w1d_sb_charge", vec![sym("+"), 1, vec![sym("shr"), sym("dlen"), 4]]]
                    ],
                    vec![sym("$x14"), vec![sym("=="), sym("dlen"), 0], vec![sym("call"), "rt_str_alloc", 0]],
                    vec![
                        sym("let*"),
                        vec![
                            vec![sym("out"), sym("val"), vec![sym("call"), "rt_str_alloc_any", sym("dlen")]],
                            vec![
                                sym("$x2"),
                                sym("kp"),
                                vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("key")], 2], 16],
                                sym("ivp"),
                                vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("iv")], 2], 16],
                                sym("dp"),
                                vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("data")], 2], 16],
                                sym("op"),
                                vec![sym("+"), vec![sym("-"), vec![sym("val->i64"), sym("out")], 2], 16],
                                sym("fl"),
                                vec![sym("call"), "rt_w1d_aead_hw_flags"]
                            ]
                        ],
                        vec![
                            sym("$x12"),
                            vec![sym("and"), sym("fl"), 2],
                            vec![
                                sym("let"),
                                vec![vec![sym("ctx"), sym("ptr"), vec![sym("alloca"), 40]]],
                                vec![
                                    sym("$x3"),
                                    sym("ctx"),
                                    0,
                                    sym("kp"),
                                    8,
                                    sym("ivp"),
                                    16,
                                    sym("dp"),
                                    24,
                                    sym("dlen"),
                                    32,
                                    sym("op")
                                ],
                                vec![sym("call"), "rt_aead_aes128_ctr_hw", vec![sym("ptr->i64"), sym("ctx")]]
                            ],
                            vec![
                                sym("progn"),
                                vec![
                                    sym("call-void"),
                                    "rt_w1d_aes_ctr_sw_run",
                                    sym("kp"),
                                    sym("ivp"),
                                    sym("dp"),
                                    sym("dlen"),
                                    sym("op")
                                ],
                                vec![sym("call-void"), "rt_w1d_aes_scrub_stack"]
                            ]
                        ],
                        vec![sym("ret"), sym("out")]
                    ]
                ]
            ]
        ]
    ]
}

/// Decode a 56-bit little-endian integer (up to 7 non-NUL ASCII bytes) onto reversed byte-string list `acc`.
// local
fn xa_air_rt_w1d_u7w(w: Val, k: Val, acc: Val) -> Val {
    if (k == 7) {
        acc
    } else {
        let b = (w & 255);
        xa_air_rt_w1d_u7w((w >> 8), (k + 1), (if (b == 0) { acc } else { cons(bytes_byte(b), acc) }))
    }
}

/// Decode a list of 7-byte packed fixnums into a string and parse into AIR S-expressions (zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_u7_lp(ws: Val, acc: Val) -> Val {
    if ws.is_none() {
        bytes_concat(reverse(acc))
    } else {
        xa_air_rt_w1d_u7_lp(tail(ws), xa_air_rt_w1d_u7w(head(ws), 0, acc))
    }
}

/// Unpack 7-byte fixnum chunks from `.text` and parse into Alien-S v2 routines with zero static `.data`/`.bss` footprint.
pub fn xa_air_rt_w1d_parse7(ws: Val) -> Val {
    xa_std_parse_lisp(xa_air_rt_w1d_u7_lp(ws, None))
}

/// Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-aes-ccm-builtins` (in `.text`, zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_aes_ccm_builtins_0() -> Val {
    vec![
        31078196345532968,
        33600475964252261,
        26860396423898161,
        11584592526205282,
        27432987452648736,
        32779057932282220,
        33046300561798002,
        32210666125554273,
        9052753598182501,
        33263990949897000,
        32776588196342127,
        26859288607680095,
        28191616153056371,
        32776588196148321,
        13919153121354847,
        26860396423886898,
        9052455902142818,
        31006367295042088,
        11294360224754793,
        28550371852250994,
        13923525718057504,
        27407996164464484,
        10177251964515173,
        29590539760318328,
        30997914526445686,
        11659659931840288,
        11584592992346153,
        32495466816022560,
        32195304219438624,
        9119801085536612,
        13546456241486888,
        11668453100888105,
        11294623291416617,
        11593389928554556,
        9062387305162784,
        30511586794692904,
        28547892241838624,
        33904966429581428,
        27347192565231648,
        14672301441117292,
        10177217756211504,
        9139640529335160,
        9068911230918704,
        9066783880279657,
        30997655989547108,
        31655391275397920,
        30518463015952425,
        28536035251200544,
        13919153121354849,
        30790046686591026,
        9045095502275425,
        29623237469302824,
        11672915319731254,
        30506375987603753,
        9117603259100524,
        28201886443401762,
        27693809326711135,
        33622375754984803,
        30153154762207839,
        32413742111400048,
        11597787936353384,
        9052457211947296,
        11294399018837032,
        9126385140657761,
        32762612502505778,
        9139640529856544,
        30506122455708784,
        13568112559615852,
        33816751962138921,
        13546500602929203,
        29590297989114656,
        28182914795597942,
        9128283848450160,
        9052762132197939,
        9605799255040808,
        28254585724302450,
        15817786666606943,
        33610281379980127,
        12792218375430178,
        32760087264520510,
        27910141288982904,
        29677425913523297,
        33600475964252260,
        26867002050044977,
        26871460193793123,
        31642983152383346,
        31635287880132896,
        11586036922609184,
        33055108365297961,
        32125669881047412,
        27970906625630068,
        28258983854697827,
        15613220406960162,
        32780217444494112,
        30434964539455025,
        11586019591745125,
        9052451571117344,
        9134134671991080,
        28273260578172782,
        9069287908581417,
        29400013757378088,
        14672357309030514,
        27347192464547881,
        9128581139555438,
        29598991149249841,
        28831532385312870,
        27412096730345504,
        28263425116040300,
        13923525718057504,
        27407996164464484,
        9130804657681253,
        27619964847682927,
        13841891039518832,
        11294360229144096,
        32686548631709289,
        30443416079835244,
        33040496886576229,
        11294675020292198,
        9114278953774177,
        11294360224740913,
        28839511931975716,
        9068910152265760,
        30792291960498480,
        28839511936561251,
        17501150830471200,
        9054650597799024,
        30514141288493154,
        11585777903758880,
        11294361353723945,
        31373659879530851,
        26868156335154281,
        30790050914775415,
        30153154845040991,
        15254024998559856,
        17501418159089696,
        28839511932024425,
        9061269138120745,
        27412096730360934,
        28263425116040300,
        13923525718057504,
        26850492262997860,
        33040734306329978,
        9119853598220902,
        11585730806101553,
        29682920284366880,
        26868156335154542,
        30790050914775415,
        11294331136732511,
        31560877420470568,
        33816751962157684,
        15254024998559799,
        12701735112697376,
        27347191335493694,
        31364808069772404,
        9052710647199079,
        11294365781945384,
        31642983421453352,
        9117568898705440,
        29117684078884457,
        31646281800622195,
        9117568898705440,
        29117684078884457,
        30520381894303859,
        27425583061298789,
        27338481364181092,
        11600058670868338,
        31362642013610272,
        9064607551349857,
        14691813745455713,
        9128581143797801,
        29590488058129448,
        32483363275158582,
        31648480824013600,
        9117568898705440,
        29117684078884457,
        31560558666063987,
        31362642013480300,
        9064607551349857,
        15819912675553889,
        9128581145042985,
        29590488058129448,
        32483363275158582,
        33332932638029088,
        13827652177652833,
        11661855935045685,
        11294360341605152,
        32216172273759586,
        27988534159812640,
        9052456234328161,
        14696523932197416,
        17501418159089696,
        28839511932024425,
        33816751962138921,
        12723782249095219,
        33054757425016894,
        9060113943245172,
        9052485930459184,
        33040462717133864,
        15797989766340710,
        33816751962140704,
        13546423310229556,
        29598992378570784,
        30506088594415718,
        15235010015555173,
        31287841009967156,
        9126395119149170,
        12710493775491880,
        14109407355630624,
        11596687268192297,
        27433279509309472,
        11585730806620268,
        31634518895831072,
        12229268422008953,
        11594489272820256,
        17501150830471200,
        11664092338222192,
        9052753379487264,
        9118715554068264,
        33332933743885352,
        33816751962156129,
        11294623496544308,
        11658260120674349,
        11294614789105696,
        28548201484281971,
        9126395119149166,
        14109109992497259,
        10177217756214581,
        13827918332637816,
        30506375987603753,
        9117603259100524,
        28201886443401762,
        28536035132793695,
        31279389620576883,
        29662763042305141,
        28745843207057696,
        9119801085536620,
        31073763598548520,
        33816751962140704,
        31073763716505656,
        16932618224871456,
        15235307262468384,
        14109110110270005,
        16932618224871456,
        14672357309047072,
        14134454863018290,
        13827690698716729,
        30224973891709232,
        11294623291416677,
        15253663008694332,
        9052753379485728,
        11294361386314849,
        30513785042182189,
        28548137054989925,
        33816751962138990,
        13546423310229555,
        11593388983857184,
        17214093201582112,
        9128581144256573,
        31369548449982770,
        14768795476323943,
        9060114970796576,
        32413741910745384,
        31073763598561896,
        14976663169873952,
        14768795476306217,
        9061214482424352,
        30506089236554024,
        11598976635661925,
        9119801085536553,
        28548167121059112,
        31569315987071086,
        10177218917920626,
        9119853598225528,
        9052507757223984,
        33040462733911080,
        14695188193681510,
        32210693283913769,
        27619947700625509,
        27628666462692981,
        9062395764897651,
        9116525322728488,
        28548137055564649,
        11294360224737646,
        11294657622274672,
        28839511932041252,
        11598976635645984,
        27619957443668000,
        14973287610214005,
        31371760358140213,
        9064607551350130,
        11294398732465506,
        14696555088409442,
        11586028169879840,
        28548991753464105,
        31569317333066605,
        28839511931449972,
        9052753379485728,
        31593561262025000,
        9052761897333364,
        11294361235710324,
        31373659879530851,
        26868156335154281,
        30790050914775415,
        30153154845040991,
        15254024998559856,
        12701769321243168,
        11294361352806449,
        27338524074206825,
        30224973896246636,
        30506375987603813,
        9117603259100524,
        28201886443401762,
        28541532690932575,
        9130804657677413,
        11294416198464879,
        27430755414122539,
        9056849616266603,
        27430755380849761,
        11659659927184747,
        27412096730343721,
        28263425116040300,
        13923525718057504,
        28815371048017764,
        31642983151723877,
        9066785289891616,
        31073763850219632,
        27910141293389344,
        29677425913523297,
        33600475964252260,
        28254585724298289,
        27689479982905951,
        28839511930857077,
        9052456016556320,
        31078196345532968,
        33600475964252261,
        26860396423898161,
        11303117550155122,
        32774381975859809,
        15613220406438258,
        26867018140512032,
        9052457177280623,
        14696524061621805,
        32216190540062761,
        27432159852503155,
        28547892241851506,
        33816752095767156,
        30443416200814642,
        31915941392834927,
        29598991334664480,
        32216172773323830,
        17501392070912032,
        27413196242695785,
        26868156335153524,
        26850492262997860,
        29099040803092328,
        13546160038421107,
        10177218884280361,
        9060414439698808,
        30506375987605606,
        33600475964252268,
        28254585724298289,
        27422259685058655,
        30153183663911783,
        28254628854898800,
        32194938287843616,
        30997608711353191,
        28254628854898800,
        32194938287843616,
        30997608845570919,
        31362642013480300,
        9064607551349857,
        15253664187249249,
        30443417274228777,
        14696523931869551,
        14109428864409888,
        31073763598543156,
        9117568898705440,
        29117684078884457,
        31560558699552883,
        28254628854898800,
        32194938287843616,
        9052486264451943,
        30443417240956016,
        14696523931869551,
        14672378817831200,
        31073763917310264,
        9117568898705440,
        29117684078884457,
        30434658859950195,
        9056849620656502,
        31073763816650033,
        11594489356296233,
        32774381993404448,
        31362935157170290,
        11585795414581603,
        32774380851374112,
        11294361487876210,
        9133043677687156,
        32404993297641512,
        9052456234328180,
        32216172270220072,
        9054969834514464,
        11585769628005491,
        9063790350442537,
        9060114059243617,
        10177217756667960,
        13546191042131064,
        27433279509309472,
        11294360225259628,
        9140722866152813,
        27338443716849704,
        29598991149768752,
        32216172773323830,
        30520381897993760,
        30796393520655973,
        15261737462819952,
        28826068684387885,
        11294614789105696,
        28268861235150113,
        9052494523819552,
        32686548631693616,
        9052485934015852,
        28548137056287784,
        11585761056006254,
        9053878660900896,
        31560873074501672,
        30518462025593460,
        14134437266678639,
        33904966429059369,
        27347192565231648,
        15516726371249260,
        33816751962138930,
        9134121718784050,
        9075541317937448,
        11593389894364257,
        11294614789105696,
        15816612928561195,
        9052753379483936,
        15253718625236273,
        11585731024724009,
        29308807303931936,
        31287841126380132,
        11294623291416690,
        9128581143797822,
        13546207500577072,
        11294674931687465,
        29400013757769843,
        30526979030130802,
        13827635165556325,
        12710492547260457
    ]
}

/// Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-aes-ccm-builtins` (in `.text`, zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_aes_ccm_builtins_1() -> Val {
    vec![
        13827923722529824,
        30724891056089385,
        11294705017122149,
        28261985048228976,
        29598991149768818,
        32216172773323830,
        30520381897993760,
        33816751962156645,
        11593389840015417,
        28548172627781664,
        30434941959153696,
        10177217760616822,
        9132974823978104,
        30153235337588008,
        9117624493940777,
        30522582145463080,
        30514141288492645,
        9052456182901536,
        11294360225527090,
        9124985296812068,
        29598991149246769,
        30506088594415718,
        11294360341605989,
        11294657622274672,
        32198545724700708,
        31069072405180704,
        9132992188915812,
        11602185987386465,
        9052456217817632,
        28261985199596584,
        27347191570964594,
        31073763598558318,
        9052456217817632,
        34182044521426216,
        9054969834514464,
        11602257694057576,
        17501150830471200,
        11664036503647344,
        9052753379483936,
        31569316259832872,
        31633087727673441,
        13827643587720047,
        11661855934193720,
        9119801085536553,
        13546401747189288,
        32489904712196137,
        32216172403389541,
        11294674751332395,
        30506088494342187,
        32695215893081701,
        15878186523850098,
        11647608248938528,
        10177217756211497,
        9139640529335160,
        9068911230918704,
        29623237469302824,
        9052487019410486,
        32216172403373617,
        29308806201163309,
        9064589147337316,
        17237216130918696,
        28552596292856096,
        13841890012045422,
        14129962058657056,
        27620223468382240,
        9052503114215280,
        14672366078537780,
        9128581144780856,
        15235316015183413,
        12792218375430196,
        30808454125218110,
        30506375987603753,
        27408026476617836,
        32481091208372581,
        27974201633157681,
        9701439368814957,
        17501418159089696,
        33904966296155753,
        9119801085536553,
        26867018137156904,
        11593389894365295,
        31634518895831072,
        12723782249095289,
        12147543822856254,
        28548201484152608,
        9127544777943406,
        11294361386314868,
        29664996056725540,
        9122786222040678,
        9119801085536560,
        28548218660666664,
        32413740917334126,
        28826326381196389,
        9133022337572966,
        29590488058129448,
        13546453353903158,
        9067088885325865,
        31560864681175848,
        11593388737324396,
        29669733538212137,
        29590315297957228,
        9052753379488800,
        28182825729880872,
        32210365477971561,
        11294623245362208,
        33816751966941048,
        11656062041333813,
        11294413089417248,
        32774509647115881,
        31648480856907890,
        28548201479612448,
        9052456019894382,
        11294360224737584,
        9122786273556516,
        32413740916353329,
        9125324279346277,
        32760384559870760,
        29664962183768096,
        13827635131999846,
        29598991149248544,
        9117624493940838,
        9125324281167144,
        31560648724850992,
        11585760724411756,
        12785586698135584,
        32125669863944054,
        32474506253000564,
        28563523041717363,
        28557037338062706,
        14696524061614707,
        31279398366756397,
        31073763850201456,
        27910141288982825,
        29677425913523297,
        33600475964252260,
        28254585724298289,
        27689479982905951,
        32198545723516533,
        9052775022354976,
        33263990949897000,
        32776588196342127,
        28536034978527071,
        31369502585218145,
        32404954441671263,
        11294360376385652,
        11658599075177842,
        31367040055453993,
        9118715436168306,
        11661864575594536,
        9119801085536553,
        28548218660666664,
        31569315986677870,
        10177218917920626,
        13827666018841720,
        27910141289504821,
        29677425913523297,
        33600475964252260,
        26860396423898161,
        31642983152706913,
        17501418159089696,
        11593667755390569,
        28548201484152864,
        30511586996068462,
        31369548449982761,
        14487320499613287,
        13546189952676640,
        11294360341592096,
        31373659879530851,
        26868156335154281,
        30790050914775415,
        30153154845040991,
        12792218375430256,
        13617589824940350,
        12792218375430185,
        13637381034240318,
        31569316204847145,
        14696524431585908,
        30511585800778528,
        9064889862070313,
        13827686688370785,
        11294623291416617,
        31348671704481085,
        9052485934015856,
        9128589785198632,
        33263990949897000,
        32776588196342127,
        27975284048361311,
        9045009486405485,
        31569317231817313,
        14696524431585908,
        30511585804776480,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        32481091208962915,
        31569317181726754,
        14696524431585908,
        31648480823894304,
        31279380934979616,
        11294361352806512,
        9122820314986532,
        29669733538212144,
        29590315297957228,
        9052753379488800,
        29598991338972200,
        32216172773323830,
        9130821838120992,
        31073763850201896,
        13546160038439200,
        11294674936932384,
        9127544778749988,
        15050270453016937,
        11586005533487904,
        14410715396317225,
        11585730939742496,
        29114459899830313,
        30518463015952494,
        9605764845893165,
        26850286406431858,
        32481091208962915,
        31569317181726754,
        14696524431585908,
        31648480823894304,
        31279380934979616,
        11294361352806512,
        29590492638311539,
        32483363275158582,
        11664096628847648,
        12785586698135584,
        32125669863944054,
        27970906625630068,
        9679419306110307,
        11294679097303328,
        15315364513739888,
        28745809926561844,
        16176170359859564,
        9119789295609888,
        9052485933670448,
        9118715554068264,
        30526980036246568,
        28555588823248485,
        28823050461913460,
        29664963076237344,
        32210709204985446,
        11294674936932384,
        9127544778749988,
        15050270453016937,
        11586005533487904,
        11294413089417248,
        32774509647115881,
        31648480856907890,
        28548201479612448,
        9052456019894382,
        11294360224737584,
        9122786273556516,
        28555588823230769,
        11294644866392436,
        9135169506927987,
        28826326383017256,
        9061213454475366,
        28826068683663664,
        11294614789105696,
        13546444680084797,
        30522581268832297,
        9052456132570725,
        33263990949897000,
        32776588196342127,
        32496475861776223,
        32199723606896492,
        32481173248827247,
        12723782249095202,
        31647382541463614,
        11661855935176745,
        9052456015702313,
        33263990949897000,
        32776588196342127,
        28536034978527071,
        31369502585218145,
        32404954441671263,
        11294360477114484,
        9074532130252393,
        30511586794692904,
        9052485929480736,
        33263990949897000,
        32776588196342127,
        28536034978527071,
        27713681872871283,
        9688223789118303,
        32762638272309545,
        9052456020045600,
        31078196345532968,
        33600475964252261,
        26860396423898161,
        9045104261361253,
        31647653140441128,
        11597882341748325,
        33249753016510496,
        31364841032215649,
        30506457462301550,
        9117568659365929,
        28191616270098806,
        30506457462043745,
        31073763917832233,
        11586019513475190,
        27432987452648736,
        16176170359859564,
        33258166958893088,
        14696524431584353,
        33530884731005728,
        12785539801948270,
        31364807008872766,
        27434052758102894,
        17501392070912032,
        28254567451080297,
        33258166841450537,
        14696524431584353,
        9052697795847200,
        30506457592001655,
        32686505921691181,
        9052457312085356,
        11294416198706216,
        9074411871171183,
        30248803515654440,
        9052494519416608,
        17206429806128936,
        33531137949247520,
        11595587756957806,
        9332794055403552,
        9117624493940797,
        14109110226149751,
        11294445989797929,
        9117662062079585,
        11585730956503351,
        33600475964252201,
        26865958440100913,
        32216186216542062,
        9052427078694495,
        11294416198706216,
        28268861235150113,
        9052515999184672,
        26868156335139120,
        32213927062679927,
        33053928529555039,
        11578322932096877,
        11294425974319136,
        33530900547398511,
        31084431358959723,
        9128657174734880,
        11294601916721458,
        11595588700676141,
        9056849620135712,
        30153183814771831,
        33816751966676332,
        11602185937690678,
        11294657588522528,
        9128622815606820,
        31073763598543160,
        31279140730841120,
        30509386778026081,
        15331745429745253,
        9052520293101344,
        32413742077930612,
        14390908399153761,
        13924370546174249,
        11294674931687478,
        31073763766320417,
        16932617198121248,
        15516782239182368,
        30520382245576745,
        9052499099020901,
        9332793820471592,
        9128581145043005,
        9133020994873648,
        31073763917315112,
        9075541313926176,
        15253664103230580,
        11294445989797929,
        28548218663235169,
        11593388733309038,
        32776588192459049,
        27975284048361311,
        11578288571047789,
        27347192363165728,
        9074411871167598,
        31073781017441129,
        9073342290669600,
        30526980124666980,
        32132265939660389,
        30515219325285477,
        33816751962138921,
        31073763850723384,
        17214093201582112,
        31647653140439101,
        28182858944245349,
        9056849620788588,
        30526980124666980,
        33332932637191781,
        13827652177652833,
        11661855935045685,
        28548129879322400,
        11294623291416686,
        31348671704481085,
        9052485934015856,
        31073763850201896,
        9052753379488800,
        9052457177279600,
        11294416198706216,
        31560640134935151,
        9052485934015852,
        31073763850206760,
        15822187611891744,
        9066801391809332,
        9052457177279604,
        17214093168369960,
        9126365109166141,
        9074536425204018,
        14977686684658800,
        11294360225592117,
        17237216130788961,
        14390873675951136,
        31560644799504425,
        15540708344489324,
        11585786775484215,
        33600475964252201,
        26860396423898161,
        11294360111178082,
        31371438102968356,
        28268861235159668,
        32780217439954976,
        14691813661437023,
        29308758986137641,
        12789966604087408,
        29673757944866151,
        29041866228375661,
        32783511679759461,
        13634391400720416,
        9052702091736096,
        32413742179508582,
        11294683324312677,
        31279173748159087,
        9128581143688309,
        17214092174832946,
        30449202658549821,
        31069394530754927,
        14109111321846372,
        11294445989797929,
        28254628855243636,
        12773500728271136,
        9052727861601636,
        9073673136777520
    ]
}

/// Packed 7-byte ASCII chunk 2 for `xa-air-rt-w1d-aes-ccm-builtins` (in `.text`, zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_aes_ccm_builtins_2() -> Val {
    vec![
        13634391405525102,
        30997700063797289,
        11660773598196856,
        11585765015298089,
        11294683358308384,
        27432954505817896,
        11659674120626284,
        9119801085536553,
        32476713577161000,
        31569315986677876,
        29317517334245234,
        30997931728514416,
        33816751962158200,
        12723782249095219,
        31639685960069182,
        31287841126361392,
        9126395119149170,
        11602185787043700,
        9068910036267296,
        31073763570513263,
        32773641845155872,
        11593388733767778,
        9043983056709664,
        15315269806486895,
        9126365106154804,
        13634391405391656,
        9052456015704608,
        9128589785198632,
        17237216130918696,
        31362664612767776,
        28268862493451361,
        11595587761237858,
        12785586698135584,
        32125669863944054,
        32474506253000564,
        29117685289934690,
        14390593541120613,
        11294674819164192,
        9128581143797803,
        30522582044799784,
        9052456149347941,
        11294360224737588,
        33054756066059635,
        30518463015952500,
        32777951111160352,
        27988534159826802,
        31279054853136735,
        11661855934084213,
        28547892241836329,
        32194972444797556,
        9133043677688679,
        27412402952495400,
        11294360225461792,
        14191873861253156,
        27432987451533344,
        9064607553301868,
        11595587761300843,
        12710492702142240,
        17501392070912032,
        31084766215550569,
        9052494519428451,
        9056849616855407,
        29623237367395880,
        11650843449242678,
        14184177279250976,
        27432987451533344,
        9064607553301868,
        14109110936297828,
        12710493725597737,
        17501392070912032,
        32780217440548457,
        9052456016289833,
        32194938275374120,
        12147542710055783,
        15253663096991520,
        9054650593976361,
        11600058666610287,
        28548192890401056,
        12147542778323054,
        15253663096336160,
        30506088393809961,
        11294390473485925,
        13827674664280107,
        31560623156373814,
        9066801060013420,
        11294361386314868,
        27991539359250468,
        9126412000897056,
        28201886443401762,
        33058326457836383,
        32483363275154030,
        9129722326493216,
        26867018135844401,
        9052457177280623,
        17237216130918696,
        9052490228265504,
        33054757457588776,
        31369548449982836,
        9119801085554279,
        32476713577161000,
        29317516172992628,
        29309081868250480,
        32132265939644528,
        30515219325285477,
        11585730806098217,
        11294360224737577,
        28550371852250994,
        26848284902564384,
        27408021968943458,
        27970717659263845,
        32195300124749155,
        9045048140591967,
        33249753016510504,
        31364841032215649,
        30506457462301550,
        9117568659365929,
        31569315990626678,
        9052744723079284,
        33249705771955240,
        17501064708844641,
        9052744723081248,
        27412390016545832,
        26868156335156332,
        30790050914775415,
        9703681694786911,
        9140675750670368,
        27338692572901230,
        32686781767902305,
        11294360229274988,
        28550371852250994,
        26848284902564384,
        27408021968943458,
        27970717659263845,
        32195300124749155,
        9045056798355295,
        33249753016510504,
        31364841032215649,
        30506457462301550,
        9117568659365929,
        27910141293388150,
        9052744723079284,
        33249705771955240,
        17501064708844641,
        9052744723081248,
        27412390016545832,
        26868156335156332,
        30790050914775415,
        9703681694786911,
        9140675750670624,
        27338692572901230,
        32686781549798497,
        176788759916
    ]
}

/// Unpack and parse `xa-air-rt-w1d-aes-ccm-builtins` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_aes_ccm_builtins() -> Val {
    xa_air_rt_w1d_parse7(xa_append_fast(
        xa_air_rt_w1d_aes_ccm_builtins_0(),
        xa_append_fast(xa_air_rt_w1d_aes_ccm_builtins_1(), xa_air_rt_w1d_aes_ccm_builtins_2())
    ))
}

/// Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-ecc-vmul-routine` (in `.text`, zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_ecc_vmul_routine_0() -> Val {
    vec![
        31078196345532968,
        33600475964252261,
        15258139492312113,
        11303117550284639,
        28183142145161252,
        33610010523099424,
        12701735112963104,
        27347191335493694,
        31364808069772404,
        9052710647199079,
        17237216130918696,
        11294360341605152,
        33610009718913060,
        12785586698135584,
        32125669863944054,
        26799724894904180,
        33052829017861997,
        28182830075371372,
        11294361180463392,
        31373659879530851,
        26868156335154281,
        27975309737603447,
        28182829891677535,
        9061214409744672,
        29598991149265012,
        30153269899173990,
        33816751962140960,
        11294696288563761,
        31373659879530851,
        26868156335154281,
        31363978113659504,
        29378338449486958,
        9113991001416311,
        30506375987603810,
        9117603259100524,
        28201886443401762,
        31933525894849887,
        9113991001416306,
        11664118103744610,
        11294623291416617,
        11595588862754109,
        9062387305162784,
        30506375987623784,
        9117603259100524,
        14973631984857634,
        29378282363379510,
        9113991001416311,
        30506375987603810,
        9117603259100524,
        28201886443401762,
        28254559988311391,
        9113991001416292,
        11294360225259618,
        33610009718913060,
        12785586698135584,
        32125669863944054,
        26799724894904180,
        9701439368754547,
        11648365253125152,
        12785586698135584,
        32125669863944054,
        28533856579051380,
        9678405794489187,
        9115090462729248,
        11585730806098225,
        29682920284366880,
        26868156335154542,
        14973631983792503,
        9045091308625718,
        28182920281991208,
        33610010762223728,
        12701735112963104,
        27347191335493694,
        31364808069772404,
        9052710647199079,
        29308797528319016,
        29114459899830391,
        30518463015952494,
        9605764845893165,
        15258139492316274,
        32474575995366751,
        28182830075371377,
        11593389927637104,
        11586053940062240,
        9135178209828905,
        31560877386901544,
        30518462025593460,
        11595669213111151,
        30792291960498473,
        32481163167232099,
        17501150830471200,
        11664036503647344,
        10177217756803872,
        9130834856524152,
        29623237469302824,
        11667353588741174,
        11597877124031008,
        28548172627781664,
        9115089860700192,
        30506375987603760,
        9117603259100524,
        28201886443401762,
        31933525894849887,
        32123814668149362,
        32686492664012912,
        15894695383148912,
        32413741995206688,
        11599986758283880,
        30510842753611552,
        17237216131834725,
        9052485933692704,
        30510842753594157,
        17237216131834725,
        9052490228660000,
        15540743036285492,
        28555588824021298,
        17214093436085612,
        11595588834893885,
        16099273349279776,
        14981061603113268,
        29598991149246761,
        11294445989797990,
        29400013757247073,
        31069072409436274,
        11596781609689188,
        11593388733308969,
        12785586698135584,
        32125669863944054,
        28533856579051380,
        9689400810103651,
        9130834727563808,
        31652879003578465,
        33816751962138921,
        11594489200129074,
        30792291960498473,
        15315269806813283,
        9133043679636788,
        32481163161989220,
        27910141289575200,
        29677425913523297,
        33600475964252260,
        28254585724298289,
        27689479982905951,
        32481163161527925,
        9052456016294688,
        31078196345532968,
        33600475964252261,
        26849401341174833,
        30810923764888176,
        10177251964513397,
        30153429718415224,
        9052457328451696,
        11294360207375917,
        30997927651734625,
        11650916469270383,
        16932618224871456,
        9130804658382880,
        13570383502991987,
        32762612502505776,
        31560864748808224,
        30518462025593460,
        11597881121268591,
        30506375987603753,
        9117603259100524,
        28201886443401762,
        29659558979989599,
        9054650592556654,
        11593466209395315,
        9138488359283488,
        29623237469302824,
        11586037006480438,
        12785586698135584,
        32125669863944054,
        27407956672208756,
        32199723605844325,
        9045022706130799,
        9052503477874804,
        11585732068340264,
        9053878660900896,
        31560821819713576,
        30518462025593460,
        14690790150333295,
        33816751962138932,
        11294636365652018,
        15315364513739888,
        9052719287509044,
        9054650597208936,
        14126736390845553,
        9123075108907316,
        9123148089797416,
        31560558732916017,
        9123075108927536,
        9054650598240368,
        11595669213635443,
        12147543919194144,
        14696211623932704,
        11294703977766953,
        16079710684651563,
        27975293006260534,
        29664218666706976,
        34375308567261472,
        9054650598059625,
        13570383507186547,
        12147542715539497,
        16098088949347104,
        11294395842177330,
        14109385847676971,
        9062673591907378,
        9123075108907816,
        14482905291437362,
        29664218666706976,
        32686458707391008,
        27992604694552628,
        9052486232121449,
        32404992050607476,
        11595678117554531,
        9054650597667872,
        14698491027219315,
        12147543671906345,
        14694012600677152,
        9122856183015736,
        9123075108907816,
        34179556591024180,
        27992604694552681,
        9052494805409897,
        9054650597208177,
        14694101570642803,
        11294666430554153,
        15235285754519595,
        9061501065836592,
        15235255952747304,
        13643226148319799,
        9115445855201312,
        34182855125905464,
        27711129717841968,
        29590233862584352,
        30724891056091424,
        27620253666340197,
        14696524061632117,
        31842348320177709,
        11597881117585528,
        12785586698135584,
        32125669863944054,
        31630081322868596,
        9693772849231154,
        27975293006262816,
        34182855248146720,
        31652880182681648,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        9060474569170978,
        29308792943442289,
        11294361420832887,
        31373659879530851,
        26868156335154281,
        14973631983792503,
        13546131169435446,
        13643226148860960,
        9138488355091488,
        27412096730361972,
        28263425116040300,
        13923525718057504,
        26799724894904164,
        32686496958017647,
        13919955476291633,
        11664118108350496,
        12785586698135584,
        32125669863944054,
        31630081322868596,
        9693772849231154,
        9139348689662496,
        29308794351661428,
        11294361420832887,
        31373659879530851,
        26868156335154281,
        14973631983792503,
        14390556099567414,
        13643226148926496,
        9138488355152672,
        27412096730361972,
        28263425116040300,
        13923525718057504,
        26799724894904164,
        32686496958017647,
        27901415245553715,
        31652880182681649,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        9062673592360994,
        29308802941596276,
        11294361420832887,
        31373659879530851,
        26868156335154281,
        14973631983792503,
        14109081122856758,
        9062673592579104,
        32686794518573684,
        30506375987603824,
        9117603259100524,
        28201886443401762,
        31348408840253535,
        14201430464275056,
        9062673592579104,
        9052762216101736,
        33263990949897000,
        32776588196342127,
        14197303840700255,
        9045065554933301,
        14201430486556721,
        32686794518573344,
        30506375987603824,
        9117603259100524,
        28201886443401762,
        31348408840253535,
        14764380417696368,
        13634083639816224,
        31652880182681720,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        33832454363226146,
        9064872615834656,
        9052762216101736,
        33263990949897000,
        32776588196342127,
        14197303840700255,
        9045065554933301,
        13638480533135409,
        32686794518573344,
        30506375987603824,
        9117603259100524,
        28201886443401762,
        31348408840253535,
        14482905440985712,
        9063773104206880,
        9052762216101736,
        33263990949897000,
        32776588196342127,
        14197303840700255,
        9045065554933301,
        14482905463267378,
        9138488355288096,
        27412096730361972,
        28263425116040300,
        13923525718057504,
        26799724894904164,
        31560597051175023,
        32686502662142256,
        31652880182681651,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        9063773104185378,
        33832454367752304,
        11664118108350496,
        12785586698135584,
        32125669863944054,
        31630081322868596,
        9693772849231154,
        32686502662123552,
        33610009740058674,
        27910141293655072,
        29677425913523297,
        33600475964252260,
        15258139492312113,
        9063412364504927,
        9063773108777584,
        9138488359858288,
        29404411799892084,
        9073342294617193,
        11294360443363433,
        33900314846853156,
        17214093201582112,
        9052490228637757,
        9054650598174832,
        29400013757576305,
        9122786172215404,
        11585731023612209,
        9054650598256672,
        9052494837610608,
        31842042097199473,
        30514141288491380,
        9052456233232672,
        9054650597210481,
        9052494837606769,
        29308767306803560,
        30514141288491379,
        13827909742307360,
        9052456016486441,
        33263990949897000,
        32776588196342127,
        14197303840700255,
        9045065554933301,
        14197033345228851,
        33610010897424504,
        27910141293655072,
        29677425913523297,
        33600475964252260,
        15258139492312113,
        9061213341249375,
        13827910949417076,
        11664118108350496,
        12785586698135584,
        32125669863944054,
        31630081322868596,
        9693772849231154,
        31560594165346336,
        33610009689727096,
        27910141293655072,
        29677425913523297,
        33600475964252260,
        15258139492312113,
        9060113829621599,
        33832454367752816,
        9138488355091488,
        27412096730361972,
        28263425116040300,
        13923525718057504,
        26799724894904164,
        32686501252984943,
        32686797912809522,
        31652880182681649,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        9064872615813154,
        9140721742852720,
        9052762216101736,
        33263990949897000,
        32776588196342127,
        14197303840700255,
        9045065554933301,
        34181755786502192,
        9138488355222560,
        28826068683681908,
        13827909743290400,
        30506375987603765,
        9117603259100524,
        28201886443401762,
        31348408840253535,
        14197032384209520,
        32686802207776889,
        31652880182681650
    ]
}

/// Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-ecc-vmul-routine` (in `.text`, zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_ecc_vmul_routine_1() -> Val {
    vec![
        30506375987603753,
        9117603259100524,
        28201886443401762,
        31348408840253535,
        15045855377629808,
        29308792943703072,
        11294361420832887,
        31373659879530851,
        26868156335154281,
        14973631983792503,
        14390556099567414,
        9065972127593504,
        32686794518573428,
        30506375987603824,
        9117603259100524,
        28201886443401762,
        31348408840253535,
        29679255665255024,
        33832454363378720,
        11664118108350496,
        12785586698135584,
        32125669863944054,
        31630081322868596,
        9693772849231154,
        32686511252058912,
        33610010645831729,
        27910141293655072,
        29677425913523297,
        33600475964252260,
        15258139492312113,
        9060113829621599,
        32686506957092212,
        31652880182681653,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        29688399333105698,
        9063773104337952,
        9052762216101736,
        33263990949897000,
        32776588196342127,
        14197303840700255,
        9045065554933301,
        9116477743046704,
        29669360870318458,
        11664118108350496,
        14410715396317225,
        9052456149346592,
        33263990949897000,
        32776588196342127,
        14197303840700255,
        9700365794489909,
        34375640189336096,
        9138488358429537,
        28555588823249012,
        14972189038092660,
        30515194881384489,
        29590319962529893,
        33816751962140960,
        11294636310536248,
        11294636365652011,
        15235284630005875,
        9123169564633385,
        14390861053831976,
        27412096730343730,
        28263425116040300,
        13923525718057504,
        26799724894904164,
        32686492663050351,
        9137415842832432,
        31652880182681649,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        9061574080733218,
        33335446551408756,
        11664118108350496,
        12785586698135584,
        32125669863944054,
        31630081322868596,
        9693772849231154,
        31842309609893920,
        33610009689727081,
        27910141293655072,
        29677425913523297,
        33600475964252260,
        15258139492312113,
        9060113829621599,
        29688399336667505,
        9138488355157024,
        28826068683681908,
        13827909743421472,
        30518463015952425,
        9605764845893165,
        26850286406431858,
        31647652113625712,
        31078220685123618,
        9137415842832502,
        9123143643835176,
        12710493674828584,
        14953535055620384,
        32686794518571305,
        10177217756211568,
        13827909742768760,
        32762612502505769,
        31560841998901290,
        14696524061635188,
        30153498459913773,
        9136014453451120,
        15315269806355568,
        9133043679636788,
        10177217756227957,
        11294391396217464,
        15315236586352492,
        9052485933801524,
        27425583061283179,
        30153231131287652,
        9062634937202720,
        29590488058129448,
        15253664048362550,
        30443416251473961,
        14696523931869551,
        9052503410764576,
        27425583061283947,
        30153231131287652,
        13641778895926048,
        13628585985124384,
        30153472488974368,
        9052456167481393,
        9133020994875767,
        13910060961395496,
        32413740916945184,
        14672099706694760,
        9062686476806448,
        29400013758164776,
        14691812655177842,
        9126395119149097,
        11585795381015403,
        32210365474633504,
        30153498258778144,
        11294360443494451,
        9064833964861555,
        9052456015705649,
        9135980417655848,
        11294674931687472,
        9060487458351219,
        30514141288474929,
        11596781606500128,
        32210365474938921,
        33531197979306016,
        32413740916875313,
        15235049861442664,
        9066783875606835,
        29400013758164776,
        11594488400519282,
        33531172209502240,
        9052456184324147,
        32202991148741682,
        11585765015516960,
        28555886338058272,
        12723782249095284,
        13645078659887166,
        14129962174916969,
        27986305084825641,
        14696524061636976,
        32405298273599021,
        9119853598222690,
        28548991753466934,
        29598992496092013,
        32216172773323830,
        9115445855201312,
        29598991149249590,
        32216172773323830,
        14129962058605344,
        9070387420209193,
        9052486281226792,
        9118715554068264,
        13827914038328872,
        9069287908581417,
        11866068878975528,
        33530883585632800,
        9132992188915817,
        9052511704213858,
        28268861235162978,
        14414736832160288,
        30443417258172457,
        14696523931869551,
        30514141288494368,
        11585773608990496,
        31069072408606240,
        11294623291416676,
        14953836525403452,
        32202991148738873,
        11662941286788128,
        32413742145677344,
        27620210645168744,
        30514141288474991,
        9117568898705440,
        11294686491981417,
        9054650597402739,
        14390585102199159,
        15235027061188905,
        11585731984236596,
        30997608729354281,
        32210709204985701,
        33249723002595360,
        11594488245133418,
        27347192664844576,
        32210709204984942,
        9056849620530720,
        11585998105223216,
        11294360225526048,
        33610009718913060,
        31075975797155872,
        12785586698135584,
        32125669863944054,
        26799724894904180,
        9701439369405028,
        9052507408069408,
        33263990949897000,
        32776588196342127,
        31362879360034143,
        33610281346493295,
        31842309598421026,
        15253663092074868,
        11294361554020640,
        31373659879530851,
        26868156335154281,
        27423328439710320,
        9045095502275684,
        9123130909942387,
        31653235205301614,
        31369548449982761,
        30506375987621479,
        9117603259100524,
        28201886443401762,
        14197303827195231,
        26859292634068533,
        9115445854631795,
        30506375987603765,
        9117603259100524,
        28201886443401762,
        31362879360034143,
        31842004656024431,
        9123148089813360,
        28263084740124728,
        30506375987603832,
        9117603259100524,
        28201886443401762,
        14197303827195231,
        28257867280627253,
        27711129572045663,
        28550058134761760,
        11586037011914855,
        14205845522884905,
        11585765019099188,
        9069287908581417,
        31069072404805160,
        28254628854898788,
        9135980430125344,
        9052490542623024,
        33821115921425774,
        32202991148757615,
        9052503109826080,
        13643171537889585,
        11294614789105696,
        9060483163385720,
        28550057173200168,
        14972187964944487,
        13924370546174249,
        31569317298970674,
        27910142450691954,
        29677425913523297,
        31630151127277668,
        30507480718390578,
        27711129572042847,
        27412096730346784,
        28263425116040300,
        27977483344290336,
        33050698630061923,
        11294331472732016,
        16098088832933931,
        9123148089796914,
        28263084740124722,
        27412096730345592,
        28263425116040300,
        14197304113373728,
        26848379373827637,
        29688386447112040,
        12147543667407392,
        14691889662030624,
        32211464985585961,
        27412096734881647,
        28263425116040300,
        13923525718057504,
        31630077865582436,
        30507480718390578,
        27711129572045663,
        27412096730346784,
        28263425116040300,
        13923525718057504,
        30504177958739812,
        9045065656397679,
        13827881069194024,
        29682901774316089,
        29590289679136800,
        27910141289461860,
        29677425913523297,
        33600475964252260,
        26849401341174833,
        34179556476876147,
        11294635225391209,
        14128863507587115,
        11585730939726132,
        12785586698135584,
        32125669863944054,
        28533856579051380,
        33336562861171555,
        27711129717841954,
        30997608779624992,
        12710492730583417,
        13624484219072544,
        30792291960498473,
        15315269806813283,
        9133043679636788,
        14109356045904680,
        29598991149250101,
        32216172773323830,
        14129962058605344,
        27412096730343721,
        28263425116040300,
        13923525718057504,
        26850492262997860,
        33040734306329978,
        9119853598220902,
        11585730991370546
    ]
}

/// Unpack and parse `xa-air-rt-w1d-ecc-vmul-routine` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
// local
fn xa_air_rt_w1d_ecc_vmul_routine() -> Val {
    xa_air_rt_w1d_parse7(xa_append_fast(xa_air_rt_w1d_ecc_vmul_routine_0(), xa_air_rt_w1d_ecc_vmul_routine_1()))
}

/// Target stubs for the AES ECB/CBC-MAC/CTR, fast cache-HIT GCM, and SIMD ChaCha20 leaves (`a64-p` selects `a64-aead-hw`).
pub fn xa_air_rt_w1d_aes_blk_stubs(a64_p: Val) -> Val {
    if al_truthy(&(a64_p)) {
        vec![
            vec![
                sym("routine"),
                "rt_aead_aes_ecb_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc"), sym("noinline"), sym("a64-aead-hw")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes256_ecb_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc"), sym("noinline"), sym("a64-aead-hw")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes128_gcm_fast_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes256_gcm_fast_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes128_cbcmac_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc"), sym("noinline"), sym("a64-aead-hw")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes128_ctr_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc"), sym("noinline"), sym("a64-aead-hw")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_chacha20_block_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc"), sym("noinline"), sym("a64-aead-hw")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_chacha20_xor_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc"), sym("noinline"), sym("a64-aead-hw")],
                vec![sym("ret"), 0]
            ]
        ]
    } else {
        vec![
            vec![
                sym("routine"),
                "rt_aead_aes_ecb_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes256_ecb_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes128_gcm_fast_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes256_gcm_fast_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes128_cbcmac_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_aes128_ctr_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_chacha20_block_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ],
            vec![
                sym("routine"),
                "rt_aead_chacha20_xor_hw",
                vec![vec![sym("ctx"), sym("i64")]],
                sym("->"),
                vec![sym("i64")],
                vec![sym("attrs"), sym("noguard"), sym("no-tc")],
                vec![sym("ret"), 0]
            ]
        ]
    }
}

/// Unexpanded compact SHA-1, HMAC-SHA1, and AES block-mode routine list.
// local
fn xa_air_rt_w1d_sha1_raw() -> Val {
    cons(
        xa_air_rt_w1d_sha1_compress_routine(),
        xa_append_fast(
            xa_air_rt_w1d_sha1_hash_routines(),
            xa_append_fast(
                xa_air_rt_w1d_hmac_sha1_routines(),
                xa_append_fast(
                    xa_air_rt_w1d_aes_blk_sw(),
                    xa_append_fast(
                        xa_air_rt_w1d_aes_mode_builtins(),
                        xa_append_fast(xa_air_rt_w1d_aes_ccm_builtins(), xa_air_rt_w1d_ecc_vmul_routine())
                    )
                )
            )
        )
    )
}

/// Complete SHA-1, HMAC-SHA1, and AES block-mode routine list merged into `xa-air-rt-w1d-routines` (eagerly expanded).
pub fn xa_air_rt_w1d_sha1_routines() -> Val {
    xa_air_rt_w1n_expand_list(xa_air_rt_w1d_sha1_raw(), None, xa_air_rt_w1n_stmpl(), None)
}

/// Lazy SHA-1, HMAC-SHA1, and AES block-mode routine list merged into `xa-air-rt-w1d-routines-lazy` (expanded on demand).
pub fn xa_air_rt_w1d_sha1_routines_lazy() -> Val {
    xa_air_rt_w1n_lazy_list(xa_air_rt_w1d_sha1_raw(), sym("w2p"), None, None)
}

