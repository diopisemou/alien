// [Alien pure view (ts) | 24 fns, 0 structs | 0 effectful]
// integer model: every Alien integer is a BigInt (123n; exact, arbitrary precision); f64 values are Numbers;
// mixing the two throws TypeError as in Alien. String(x) prints an integer without the n suffix.
// Alien semantics helpers used below
const sym = (s: string): symbol => Symbol.for(s); // an Alien symbol: interned by name, so === / switch compare symbols by name

/** Static error strings for invalid midstate/block arguments passed to HMAC-SHA256 and SHA-256 midstate builtins. */
export function xaAirRtW1dHmacData(): unknown {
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
  ];
}

/** Precompute 64-byte opaque HMAC-SHA256 midstate `ipad_st[32] || opad_st[32]` into `out_obj + 16`, wiping scratch. */
// local
function xaAirRtW1dHmacInitRawRoutine(): unknown {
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
        [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16n]]
      ],
      [
        sym("if"),
        [sym("=="), [sym("call"), "rt_w1d_sha256_hw_flag"], 0n],
        [sym("call-void"), "rt_w1d_aes_scrub_stack"]
      ],
      [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2n]]]
    ]
  ];
}

/** Frameless tailcall entrypoint `bytes-hmac-sha256-init(key) -> str(64)` plus GC-safe slow/sandbox helper. */
// local
function xaAirRtW1dHmacInitBuiltin(): unknown {
  return [
    [
      sym("routine"),
      "rt_w1d_hmac_sha256_init_slow",
      [[sym("key"), sym("val")]],
      sym("val"),
      [
        sym("if"),
        [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
        [
          sym("$x8"),
          [
            sym("klen0"),
            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("key")], 2n], 8n],
            sym("kcost"),
            [sym("select"), [sym(">"), sym("klen0"), 64n], sym("klen0"), 0n]
          ],
          [sym("call-void"), "rt_w1d_sb_charge", [sym("+"), 2n, [sym("shr"), sym("kcost"), 6n]]]
        ]
      ],
      [
        sym("let*"),
        [
          [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 64n]],
          [
            sym("$x2"),
            sym("ok"),
            [sym("-"), [sym("val->i64"), sym("key")], 2n],
            sym("klen"),
            [sym("$x6"), sym("ok"), 8n],
            sym("oo"),
            [sym("-"), [sym("val->i64"), sym("out")], 2n]
          ]
        ],
        [sym("tailcall"), "rt_w1d_hmac_sha256_init_raw", [sym("+"), sym("ok"), 16n], sym("klen"), sym("oo")]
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
        [sym("$x16"), [sym("!="), [sym("and"), sym("wk"), 7n], 2n], "rt_w1d_err_not_str_val"],
        [
          sym("$x8"),
          [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 88n]],
          [
            sym("$x16"),
            [
              sym("or"),
              [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
              [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
              [sym("$x2"), sym("ok"), [sym("-"), sym("wk"), 2n], sym("klen"), [sym("$x6"), sym("ok"), 8n]]
            ],
            [sym("$x3"), sym("op"), 0n, 22544n, 8n, 64n, 80n, 0n],
            [
              sym("tailcall"),
              "rt_w1d_hmac_sha256_init_raw",
              [sym("+"), sym("ok"), 16n],
              sym("klen"),
              sym("hp0")
            ]
          ]
        ]
      ]
    ]
  ];
}

/** Compute 32-byte HMAC-SHA256 tag from precomputed 64-byte midstate `stp` into `out_obj + 16`, wiping scratch. */
// local
function xaAirRtW1dHmacMacRawRoutine(): unknown {
  return [[sym("routine"), "rt_w1d_hmac_sha256_mac_raw", [[sym("$x7"), sym("stp"), sym("mp"), sym("mlen"), sym("out_obj")]], sym("val"), [
    sym("let*"),
    [
      [sym("scratch"), sym("ptr"), [sym("alloca"), 160n]],
      [sym("mblk"), sym("ptr"), [sym("ptr+"), sym("scratch"), 32n]],
      [sym("sptr"), sym("ptr"), [sym("i64->ptr"), sym("stp")]],
      [sym("$x2"), sym("shani"), [sym("call"), "rt_w1d_sha256_hw_flag"], sym("pos"), 0n]
    ],
    [
      sym("vstore"),
      [sym("vec"), sym("i8"), 16n],
      sym("scratch"),
      0n,
      [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("sptr"), 0n]
    ],
    [
      sym("vstore"),
      [sym("vec"), sym("i8"), 16n],
      sym("scratch"),
      16n,
      [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("sptr"), 16n]
    ],
    [
      sym("if"),
      [sym(">="), sym("mlen"), 64n],
      [
        sym("$x9"),
        [sym("nblks"), [sym("shr"), sym("mlen"), 6n]],
        [
          sym("$x12"),
          sym("shani"),
          [sym("call-void"), "rt_sha256_blocks_shani", sym("scratch"), sym("mp"), sym("nblks")],
          [sym("call-void"), "rt_w1d_sha256_blocks_scalar", sym("scratch"), sym("mp"), sym("nblks")]
        ],
        [sym("set!"), sym("pos"), [sym("shl"), sym("nblks"), 6n]]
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
        [sym(">="), sym("rem"), 56n],
        [
          sym("progn"),
          [
            sym("$x3"),
            sym("mblk"),
            0n,
            [sym("load"), sym("i64"), sym("mptr"), 0n],
            8n,
            [sym("load"), sym("i64"), sym("mptr"), 8n],
            16n,
            [sym("load"), sym("i64"), sym("mptr"), 16n],
            24n,
            [sym("load"), sym("i64"), sym("mptr"), 24n],
            32n,
            [sym("load"), sym("i64"), sym("mptr"), 32n],
            40n,
            [sym("load"), sym("i64"), sym("mptr"), 40n],
            48n,
            [sym("load"), sym("i64"), sym("mptr"), 48n],
            56n,
            0n
          ],
          [
            sym("$x9"),
            [sym("i"), 56n],
            [
              sym("while"),
              [sym("<"), sym("i"), sym("rem")],
              [sym("store"), sym("i8"), sym("mblk"), sym("i"), [sym("load"), sym("i8"), sym("mptr"), sym("i")]],
              [sym("$x23"), sym("i"), 1n]
            ]
          ],
          [sym("$x4"), sym("mblk"), sym("rem"), 128n],
          [
            sym("$x3"),
            sym("mblk"),
            64n,
            0n,
            72n,
            0n,
            80n,
            0n,
            88n,
            0n,
            96n,
            0n,
            104n,
            0n,
            112n,
            0n,
            120n,
            [sym("bswap64"), [sym("shl"), [sym("+"), 64n, sym("mlen")], 3n]]
          ],
          [
            sym("$x12"),
            sym("shani"),
            [
              sym("call-void"),
              "rt_sha256_blocks_shani",
              sym("scratch"),
              [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
              2n
            ],
            [
              sym("call-void"),
              "rt_w1d_sha256_blocks_scalar",
              sym("scratch"),
              [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
              2n
            ]
          ]
        ],
        [
          sym("$x9"),
          [sym("i"), 0n],
          [
            sym("while"),
            [sym("<="), [sym("+"), sym("i"), 8n], sym("rem")],
            [sym("store"), sym("i64"), sym("mblk"), sym("i"), [sym("load"), sym("i64"), sym("mptr"), sym("i")]],
            [sym("$x23"), sym("i"), 8n]
          ],
          [
            sym("$x9"),
            [sym("z"), sym("i")],
            [
              sym("while"),
              [sym("<"), sym("z"), 56n],
              [sym("store"), sym("i64"), sym("mblk"), sym("z"), 0n],
              [sym("$x23"), sym("z"), 8n]
            ]
          ],
          [
            sym("while"),
            [sym("<"), sym("i"), sym("rem")],
            [sym("store"), sym("i8"), sym("mblk"), sym("i"), [sym("load"), sym("i8"), sym("mptr"), sym("i")]],
            [sym("$x23"), sym("i"), 1n]
          ],
          [sym("$x4"), sym("mblk"), sym("rem"), 128n],
          [
            sym("store"),
            sym("i64"),
            sym("mblk"),
            56n,
            [sym("bswap64"), [sym("shl"), [sym("+"), 64n, sym("mlen")], 3n]]
          ],
          [
            sym("$x12"),
            sym("shani"),
            [
              sym("call-void"),
              "rt_sha256_blocks_shani",
              sym("scratch"),
              [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
              1n
            ],
            [
              sym("call-void"),
              "rt_w1d_sha256_blocks_scalar",
              sym("scratch"),
              [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
              1n
            ]
          ]
        ]
      ]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      32n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 0n]]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      36n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 4n]]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      40n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 8n]]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      44n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 12n]]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      48n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 16n]]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      52n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 20n]]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      56n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 24n]]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("scratch"),
      60n,
      [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 28n]]
    ],
    [
      sym("let"),
      [[sym("hcp"), sym("ptr"), [sym("i64->ptr"), [sym("val->i64"), [sym("data"), "rt_d_hmac_consts"]]]]],
      [
        sym("vstore"),
        [sym("vec"), sym("i8"), 16n],
        sym("scratch"),
        64n,
        [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("hcp"), 32n]
      ],
      [
        sym("vstore"),
        [sym("vec"), sym("i8"), 16n],
        sym("scratch"),
        80n,
        [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("hcp"), 48n]
      ]
    ],
    [
      sym("vstore"),
      [sym("vec"), sym("i8"), 16n],
      sym("scratch"),
      0n,
      [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("sptr"), 32n]
    ],
    [
      sym("vstore"),
      [sym("vec"), sym("i8"), 16n],
      sym("scratch"),
      16n,
      [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("sptr"), 48n]
    ],
    [
      sym("$x12"),
      sym("shani"),
      [
        sym("call-void"),
        "rt_sha256_blocks_shani",
        sym("scratch"),
        [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
        1n
      ],
      [
        sym("call-void"),
        "rt_w1d_sha256_blocks_scalar",
        sym("scratch"),
        [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
        1n
      ]
    ],
    [
      sym("let"),
      [[sym("op"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16n]]]],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        0n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 0n]]
      ],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        4n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 4n]]
      ],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        8n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 8n]]
      ],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        12n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 12n]]
      ],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        16n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 16n]]
      ],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        20n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 20n]]
      ],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        24n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 24n]]
      ],
      [
        sym("store"),
        sym("i32"),
        sym("op"),
        28n,
        [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), 28n]]
      ]
    ],
    [
      sym("$x9"),
      [sym("base"), [sym("ptr->i64"), sym("scratch")], sym("wi"), 0n],
      [
        sym("while"),
        [sym("<"), sym("wi"), 160n],
        [sym("store-rel"), sym("i64"), [sym("i64->ptr"), [sym("+"), sym("base"), sym("wi")]], 0n, 0n],
        [sym("$x23"), sym("wi"), 8n]
      ]
    ],
    [sym("fence")],
    [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2n]]]
  ]]];
}

/** Frameless tailcall entrypoint `bytes-hmac-sha256-mac(state64, msg) -> str(32)` plus error and GC-safe slow helpers. */
// local
function xaAirRtW1dHmacMacBuiltin(): unknown {
  return [
    [
      sym("routine"),
      "rt_w1d_hmac_sha256_bad_st",
      null,
      sym("->"),
      [sym("val")],
      [sym("attrs"), sym("noguard"), sym("noreturn")],
      [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hmac_sha256_bad_st"]],
      [sym("ret"), [null]]
    ],
    [
      sym("routine"),
      "rt_w1d_hmac_sha256_mac_slow",
      [[sym("state64"), sym("val")], [sym("msg"), sym("val")]],
      sym("val"),
      [
        sym("if"),
        [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
        [
          sym("call-void"),
          "rt_w1d_sb_charge",
          [sym("+"), 2n, [sym("shr"), [sym("$x6"), [sym("-"), [sym("val->i64"), sym("msg")], 2n], 8n], 6n]]
        ]
      ],
      [
        sym("let*"),
        [
          [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 32n]],
          [
            sym("$x2"),
            sym("os"),
            [sym("-"), [sym("val->i64"), sym("state64")], 2n],
            sym("om"),
            [sym("-"), [sym("val->i64"), sym("msg")], 2n],
            sym("mlen"),
            [sym("$x6"), sym("om"), 8n],
            sym("oo"),
            [sym("-"), [sym("val->i64"), sym("out")], 2n]
          ]
        ],
        [
          sym("tailcall"),
          "rt_w1d_hmac_sha256_mac_raw",
          [sym("+"), sym("os"), 16n],
          [sym("+"), sym("om"), 16n],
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
          [
            sym("or"),
            [sym("!="), [sym("and"), sym("ws"), 7n], 2n],
            [sym("!="), [sym("and"), sym("wm"), 7n], 2n]
          ],
          "rt_w1d_err_not_str_val"
        ],
        [
          sym("$x9"),
          [sym("os0"), [sym("-"), sym("ws"), 2n], sym("om0"), [sym("-"), sym("wm"), 2n]],
          [sym("$x16"), [sym("!="), [sym("$x6"), sym("os0"), 8n], 64n], "rt_w1d_hmac_sha256_bad_st"],
          [
            sym("$x8"),
            [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 56n]],
            [
              sym("$x16"),
              [
                sym("or"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
                [sym("mlen0"), sym("i64"), [sym("$x6"), sym("om0"), 8n]]
              ],
              [sym("$x3"), sym("op"), 0n, 14352n, 8n, 32n, 48n, 0n],
              [
                sym("tailcall"),
                "rt_w1d_hmac_sha256_mac_raw",
                [sym("+"), sym("os0"), 16n],
                [sym("+"), sym("om0"), 16n],
                sym("mlen0"),
                sym("hp0")
              ]
            ]
          ]
        ]
      ]
    ]
  ];
}

/** Compress `nblks` 64-byte blocks starting from SHA-256 IV into raw 32-byte midstate `out_obj + 16`. */
// local
function xaAirRtW1dSha256MidstateRoutines(): unknown {
  return [
    [
      sym("routine"),
      "rt_w1d_sha256_mid_bad_blk",
      null,
      sym("->"),
      [sym("val")],
      [sym("attrs"), sym("noguard"), sym("noreturn")],
      [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sha256_mid_bad_blk"]],
      [sym("ret"), [null]]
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
          [sym("op"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16n]]],
          [sym("shani"), sym("i64"), [sym("call"), "rt_w1d_sha256_hw_flag"]]
        ],
        [
          sym("vstore"),
          [sym("vec"), sym("i8"), 16n],
          sym("op"),
          0n,
          [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("h0p"), 0n]
        ],
        [
          sym("vstore"),
          [sym("vec"), sym("i8"), 16n],
          sym("op"),
          16n,
          [sym("vload"), [sym("vec"), sym("i8"), 16n], sym("h0p"), 16n]
        ],
        [
          sym("$x12"),
          sym("shani"),
          [sym("call-void"), "rt_sha256_blocks_shani", sym("op"), sym("bp"), sym("nblks")],
          [sym("call-void"), "rt_w1d_sha256_blocks_scalar", sym("op"), sym("bp"), sym("nblks")]
        ],
        [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2n]]]
      ]
    ],
    [
      sym("routine"),
      "rt_w1d_sha256_midstate_slow",
      [[sym("blk"), sym("val")]],
      sym("val"),
      [
        sym("if"),
        [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
        [
          sym("call-void"),
          "rt_w1d_sb_charge",
          [sym("shr"), [sym("$x6"), [sym("-"), [sym("val->i64"), sym("blk")], 2n], 8n], 6n]
        ]
      ],
      [
        sym("let*"),
        [
          [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 32n]],
          [
            sym("$x2"),
            sym("ob"),
            [sym("-"), [sym("val->i64"), sym("blk")], 2n],
            sym("nblks"),
            [sym("shr"), [sym("$x6"), sym("ob"), 8n], 6n],
            sym("oo"),
            [sym("-"), [sym("val->i64"), sym("out")], 2n]
          ]
        ],
        [sym("tailcall"), "rt_w1d_sha256_midstate_raw", [sym("+"), sym("ob"), 16n], sym("nblks"), sym("oo")]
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
        [sym("$x16"), [sym("!="), [sym("and"), sym("wb"), 7n], 2n], "rt_w1d_err_not_str_val"],
        [
          sym("$x8"),
          [sym("ob"), [sym("-"), sym("wb"), 2n], sym("blen"), [sym("$x6"), sym("ob"), 8n]],
          [
            sym("$x16"),
            [sym("or"), [sym("<="), sym("blen"), 0n], [sym("!="), [sym("and"), sym("blen"), 63n], 0n]],
            "rt_w1d_sha256_mid_bad_blk"
          ],
          [
            sym("$x8"),
            [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 56n]],
            [
              sym("$x16"),
              [
                sym("or"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
              [sym("$x3"), sym("op"), 0n, 14352n, 8n, 32n, 48n, 0n],
              [
                sym("tailcall"),
                "rt_w1d_sha256_midstate_raw",
                [sym("+"), sym("ob"), 16n],
                [sym("shr"), sym("blen"), 6n],
                sym("hp0")
              ]
            ]
          ]
        ]
      ]
    ]
  ];
}

/**
 * Finalize SHA-256 from precomputed 32-byte midstate over `hdr || span[mp_i64..mp_i64+mlen)` with total byte length
 * `pfx + len(hdr) + mlen`, writing `out_len` (`1..32`) bytes into `out_obj + 16` and scrubbing stack scratch.
 */
// local
function xaAirRtW1dSha256FromMidRawRoutine(): unknown {
  return [[sym("routine"), "rt_w1d_sha256_from_mid_raw", [[sym("$x7"), sym("st_p"), sym("hdr_obj"), sym("mp_i64"), sym("mlen"), sym("pfx"), sym("out_obj")]], sym("val"), [
    sym("let*"),
    [
      [sym("scratch"), sym("ptr"), [sym("alloca"), 160n]],
      [sym("mblk"), sym("ptr"), [sym("ptr+"), sym("scratch"), 32n]],
      [sym("sptr"), sym("ptr"), [sym("i64->ptr"), sym("st_p")]],
      [sym("hp"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("hdr_obj"), 16n]]],
      [sym("hlen"), sym("i64"), [sym("$x6"), sym("hdr_obj"), 8n]],
      [sym("mp"), sym("ptr"), [sym("i64->ptr"), sym("mp_i64")]],
      [
        sym("$x2"),
        sym("olen"),
        [sym("$x6"), sym("out_obj"), 8n],
        sym("tot_tail"),
        [sym("+"), sym("hlen"), sym("mlen")],
        sym("tot_bits_be"),
        [sym("bswap64"), [sym("shl"), [sym("+"), sym("pfx"), sym("tot_tail")], 3n]],
        sym("shani"),
        [sym("call"), "rt_w1d_sha256_hw_flag"],
        sym("wipe_n"),
        96n
      ]
    ],
    [
      sym("$x3"),
      sym("scratch"),
      0n,
      [sym("load"), sym("i64"), sym("sptr"), 0n],
      8n,
      [sym("load"), sym("i64"), sym("sptr"), 8n],
      16n,
      [sym("load"), sym("i64"), sym("sptr"), 16n],
      24n,
      [sym("load"), sym("i64"), sym("sptr"), 24n]
    ],
    [
      sym("if"),
      [sym("<"), sym("tot_tail"), 56n],
      [
        sym("progn"),
        [sym("$x3"), sym("mblk"), 0n, 0n, 8n, 0n, 16n, 0n, 24n, 0n, 32n, 0n, 40n, 0n, 48n, 0n],
        [
          sym("$x9"),
          [sym("i"), 0n],
          [
            sym("while"),
            [sym("<="), [sym("+"), sym("i"), 8n], sym("hlen")],
            [sym("store"), sym("i64"), sym("mblk"), sym("i"), [sym("load"), sym("i64"), sym("hp"), sym("i")]],
            [sym("$x23"), sym("i"), 8n]
          ],
          [
            sym("while"),
            [sym("<"), sym("i"), sym("hlen")],
            [sym("store"), sym("i8"), sym("mblk"), sym("i"), [sym("load"), sym("i8"), sym("hp"), sym("i")]],
            [sym("$x23"), sym("i"), 1n]
          ]
        ],
        [
          sym("let"),
          [[sym("j"), sym("i64"), 0n], [sym("dst"), sym("ptr"), [sym("ptr+"), sym("mblk"), sym("hlen")]]],
          [
            sym("while"),
            [sym("<="), [sym("+"), sym("j"), 8n], sym("mlen")],
            [sym("store"), sym("i64"), sym("dst"), sym("j"), [sym("load"), sym("i64"), sym("mp"), sym("j")]],
            [sym("$x23"), sym("j"), 8n]
          ],
          [
            sym("while"),
            [sym("<"), sym("j"), sym("mlen")],
            [sym("store"), sym("i8"), sym("dst"), sym("j"), [sym("load"), sym("i8"), sym("mp"), sym("j")]],
            [sym("$x23"), sym("j"), 1n]
          ]
        ],
        [sym("$x4"), sym("mblk"), sym("tot_tail"), 128n],
        [sym("store"), sym("i64"), sym("mblk"), 56n, sym("tot_bits_be")],
        [
          sym("$x12"),
          sym("shani"),
          [
            sym("call-void"),
            "rt_sha256_blocks_shani",
            sym("scratch"),
            [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
            1n
          ],
          [
            sym("call-void"),
            "rt_w1d_sha256_blocks_scalar",
            sym("scratch"),
            [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
            1n
          ]
        ]
      ],
      [
        sym("$x9"),
        [sym("fill"), 0n, sym("hpos"), 0n, sym("mpos"), 0n],
        [sym("set!"), sym("wipe_n"), 160n],
        [
          sym("if"),
          [sym(">="), sym("hlen"), 64n],
          [
            sym("$x9"),
            [sym("nb"), [sym("shr"), sym("hlen"), 6n]],
            [
              sym("$x12"),
              sym("shani"),
              [
                sym("call-void"),
                "rt_sha256_blocks_shani",
                sym("scratch"),
                [sym("+"), sym("hdr_obj"), 16n],
                sym("nb")
              ],
              [
                sym("call-void"),
                "rt_w1d_sha256_blocks_scalar",
                sym("scratch"),
                [sym("+"), sym("hdr_obj"), 16n],
                sym("nb")
              ]
            ],
            [sym("set!"), sym("hpos"), [sym("shl"), sym("nb"), 6n]]
          ]
        ],
        [
          sym("let"),
          [
            [sym("hrem"), sym("i64"), [sym("-"), sym("hlen"), sym("hpos")]],
            [sym("hsrc"), sym("ptr"), [sym("ptr+"), sym("hp"), sym("hpos")]],
            [sym("hi"), sym("i64"), 0n]
          ],
          [
            sym("while"),
            [sym("<"), sym("hi"), sym("hrem")],
            [sym("store"), sym("i8"), sym("mblk"), sym("hi"), [sym("load"), sym("i8"), sym("hsrc"), sym("hi")]],
            [sym("$x23"), sym("hi"), 1n]
          ],
          [sym("set!"), sym("fill"), sym("hrem")]
        ],
        [
          sym("if"),
          [sym(">"), sym("fill"), 0n],
          [
            sym("$x9"),
            [sym("need"), [sym("-"), 64n, sym("fill")]],
            [
              sym("if"),
              [sym(">="), sym("mlen"), sym("need")],
              [
                sym("let"),
                [[sym("k"), sym("i64"), 0n], [sym("dst"), sym("ptr"), [sym("ptr+"), sym("mblk"), sym("fill")]]],
                [
                  sym("while"),
                  [sym("<"), sym("k"), sym("need")],
                  [sym("store"), sym("i8"), sym("dst"), sym("k"), [sym("load"), sym("i8"), sym("mp"), sym("k")]],
                  [sym("$x23"), sym("k"), 1n]
                ],
                [
                  sym("$x12"),
                  sym("shani"),
                  [
                    sym("call-void"),
                    "rt_sha256_blocks_shani",
                    sym("scratch"),
                    [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
                    1n
                  ],
                  [
                    sym("call-void"),
                    "rt_w1d_sha256_blocks_scalar",
                    sym("scratch"),
                    [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
                    1n
                  ]
                ],
                [sym("$x10"), sym("fill"), 0n, sym("mpos"), sym("need")]
              ],
              [
                sym("let"),
                [[sym("k"), sym("i64"), 0n], [sym("dst"), sym("ptr"), [sym("ptr+"), sym("mblk"), sym("fill")]]],
                [
                  sym("while"),
                  [sym("<"), sym("k"), sym("mlen")],
                  [sym("store"), sym("i8"), sym("dst"), sym("k"), [sym("load"), sym("i8"), sym("mp"), sym("k")]],
                  [sym("$x23"), sym("k"), 1n]
                ],
                [sym("$x23"), sym("fill"), sym("mlen")],
                [sym("set!"), sym("mpos"), sym("mlen")]
              ]
            ]
          ]
        ],
        [
          sym("if"),
          [sym(">="), [sym("-"), sym("mlen"), sym("mpos")], 64n],
          [
            sym("$x9"),
            [sym("nb"), [sym("shr"), [sym("-"), sym("mlen"), sym("mpos")], 6n]],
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
            [sym("$x23"), sym("mpos"), [sym("shl"), sym("nb"), 6n]]
          ]
        ],
        [
          sym("let"),
          [
            [sym("mrem"), sym("i64"), [sym("-"), sym("mlen"), sym("mpos")]],
            [sym("msrc"), sym("ptr"), [sym("ptr+"), sym("mp"), sym("mpos")]],
            [sym("mi"), sym("i64"), 0n]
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
            [sym("$x23"), sym("mi"), 1n]
          ],
          [sym("$x23"), sym("fill"), sym("mrem")]
        ],
        [sym("$x4"), sym("mblk"), sym("fill"), 128n],
        [
          sym("$x9"),
          [sym("zi"), [sym("+"), sym("fill"), 1n]],
          [
            sym("if"),
            [sym(">="), sym("fill"), 56n],
            [
              sym("progn"),
              [
                sym("while"),
                [sym("<"), sym("zi"), 120n],
                [sym("$x4"), sym("mblk"), sym("zi"), 0n],
                [sym("$x23"), sym("zi"), 1n]
              ],
              [sym("store"), sym("i64"), sym("mblk"), 120n, sym("tot_bits_be")],
              [
                sym("$x12"),
                sym("shani"),
                [
                  sym("call-void"),
                  "rt_sha256_blocks_shani",
                  sym("scratch"),
                  [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
                  2n
                ],
                [
                  sym("call-void"),
                  "rt_w1d_sha256_blocks_scalar",
                  sym("scratch"),
                  [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
                  2n
                ]
              ]
            ],
            [
              sym("progn"),
              [
                sym("while"),
                [sym("<"), sym("zi"), 56n],
                [sym("$x4"), sym("mblk"), sym("zi"), 0n],
                [sym("$x23"), sym("zi"), 1n]
              ],
              [sym("store"), sym("i64"), sym("mblk"), 56n, sym("tot_bits_be")],
              [
                sym("$x12"),
                sym("shani"),
                [
                  sym("call-void"),
                  "rt_sha256_blocks_shani",
                  sym("scratch"),
                  [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
                  1n
                ],
                [
                  sym("call-void"),
                  "rt_w1d_sha256_blocks_scalar",
                  sym("scratch"),
                  [sym("+"), [sym("ptr->i64"), sym("scratch")], 32n],
                  1n
                ]
              ]
            ]
          ]
        ]
      ]
    ],
    [
      sym("let"),
      [
        [sym("op"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("out_obj"), 16n]]],
        [sym("wi"), sym("i64"), 0n]
      ],
      [
        sym("while"),
        [sym("<="), [sym("+"), sym("wi"), 4n], sym("olen")],
        [
          sym("store"),
          sym("i32"),
          sym("op"),
          sym("wi"),
          [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), sym("wi")]]
        ],
        [sym("$x23"), sym("wi"), 4n]
      ],
      [
        sym("$x11"),
        [sym("<"), sym("wi"), sym("olen")],
        [
          sym("store"),
          sym("i32"),
          sym("mblk"),
          0n,
          [sym("bswap32"), [sym("load"), sym("i32"), sym("scratch"), sym("wi")]]
        ],
        [
          sym("$x9"),
          [sym("bi"), 0n, sym("rem"), [sym("-"), sym("olen"), sym("wi")]],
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
            [sym("$x23"), sym("bi"), 1n]
          ]
        ]
      ]
    ],
    [
      sym("$x9"),
      [sym("base"), [sym("ptr->i64"), sym("scratch")], sym("zi"), 0n],
      [
        sym("while"),
        [sym("<"), sym("zi"), sym("wipe_n")],
        [sym("store-rel"), sym("i64"), [sym("i64->ptr"), [sym("+"), sym("base"), sym("zi")]], 0n, 0n],
        [sym("$x23"), sym("zi"), 8n]
      ]
    ],
    [sym("fence")],
    [sym("ret"), [sym("i64->val"), [sym("or"), sym("out_obj"), 2n]]]
  ]]];
}

/** Frameless tailcall entrypoint `bytes-sha256-from-midstate(st32, hdr, msg, prefix_bytes, out_len)` plus slow/error helpers. */
// local
function xaAirRtW1dSha256FromMidBuiltin(): unknown {
  return [
    [
      sym("routine"),
      "rt_w1d_sha256_mid_bad_arg",
      null,
      sym("->"),
      [sym("val")],
      [sym("attrs"), sym("noguard"), sym("noreturn")],
      [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sha256_mid_bad_arg"]],
      [sym("ret"), [null]]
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
          [sym("sar"), [sym("val->i64"), sym("pfx_v")], 3n],
          sym("olen"),
          [sym("sar"), [sym("val->i64"), sym("olen_v")], 3n]
        ],
        [
          sym("if"),
          [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
          [
            sym("$x9"),
            [
              sym("hl"),
              [sym("$x6"), [sym("-"), [sym("val->i64"), sym("hdr")], 2n], 8n],
              sym("ml"),
              [sym("$x6"), [sym("-"), [sym("val->i64"), sym("msg")], 2n], 8n]
            ],
            [
              sym("call-void"),
              "rt_w1d_sb_charge",
              [sym("+"), 1n, [sym("shr"), [sym("+"), [sym("+"), sym("hl"), sym("ml")], 8n], 6n]]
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
              [sym("-"), [sym("val->i64"), sym("st32")], 2n],
              sym("oh"),
              [sym("-"), [sym("val->i64"), sym("hdr")], 2n],
              sym("om"),
              [sym("-"), [sym("val->i64"), sym("msg")], 2n],
              sym("ml"),
              [sym("$x6"), sym("om"), 8n],
              sym("oo"),
              [sym("-"), [sym("val->i64"), sym("out")], 2n]
            ]
          ],
          [
            sym("tailcall"),
            "rt_w1d_sha256_from_mid_raw",
            [sym("+"), sym("os"), 16n],
            sym("oh"),
            [sym("+"), sym("om"), 16n],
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
            [sym("!="), [sym("and"), sym("ws"), 7n], 2n],
            [sym("!="), [sym("and"), sym("wh"), 7n], 2n],
            [sym("!="), [sym("and"), sym("wm"), 7n], 2n]
          ],
          "rt_w1d_err_not_str_val"
        ],
        [
          sym("$x16"),
          [
            sym("or"),
            [sym("!="), [sym("and"), sym("wp"), 7n], 0n],
            [sym("!="), [sym("and"), sym("wo"), 7n], 0n]
          ],
          "rt_w1d_err_not_num_val"
        ],
        [
          sym("$x8"),
          [
            sym("os0"),
            [sym("-"), sym("ws"), 2n],
            sym("oh0"),
            [sym("-"), sym("wh"), 2n],
            sym("om0"),
            [sym("-"), sym("wm"), 2n],
            sym("pfx"),
            [sym("sar"), sym("wp"), 3n],
            sym("olen"),
            [sym("sar"), sym("wo"), 3n],
            sym("hlen"),
            [sym("$x6"), sym("oh0"), 8n],
            sym("mlen"),
            [sym("$x6"), sym("om0"), 8n]
          ],
          [
            sym("$x16"),
            [
              sym("or"),
              [sym("!="), [sym("$x6"), sym("os0"), 8n], 32n],
              [sym("<"), sym("pfx"), 0n],
              [sym("!="), [sym("and"), sym("pfx"), 63n], 0n],
              [sym(">"), sym("pfx"), 72057594037927936n],
              [sym("<"), sym("olen"), 1n],
              [sym(">"), sym("olen"), 32n],
              [sym(">"), [sym("+"), sym("hlen"), sym("mlen")], 536870912n]
            ],
            "rt_w1d_sha256_mid_bad_arg"
          ],
          [
            sym("$x8"),
            [
              sym("totb"),
              [sym("and"), [sym("+"), sym("olen"), 24n], -8n],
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
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
              [sym("$x3"), sym("op"), 0n, [sym("or"), [sym("shl"), sym("totb"), 8n], 16n], 8n, sym("olen")],
              [sym("store"), sym("i64"), [sym("i64->ptr"), sym("nxt")], -8n, 0n],
              [
                sym("tailcall"),
                "rt_w1d_sha256_from_mid_raw",
                [sym("+"), sym("os0"), 16n],
                sym("oh0"),
                [sym("+"), sym("om0"), 16n],
                sym("mlen"),
                sym("pfx"),
                sym("hp0")
              ]
            ]
          ]
        ]
      ]
    ]
  ];
}

/**
 * Frameless tailcall entrypoint `bytes-sha256-slice(hdr, data, off, slen) -> str(32)` computing zero-copy
 * SHA-256(hdr || data[off..off+slen)) via the shared SHA-NI / scalar streaming core.
 */
// local
function xaAirRtW1dSha256SliceBuiltin(): unknown {
  return [
    [
      sym("routine"),
      "rt_w1d_sha256_slice_bad_arg",
      null,
      sym("->"),
      [sym("val")],
      [sym("attrs"), sym("noguard"), sym("noreturn")],
      [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sha256_slice_bad_arg"]],
      [sym("ret"), [null]]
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
          [sym("sar"), [sym("val->i64"), sym("off_v")], 3n],
          sym("slen"),
          [sym("sar"), [sym("val->i64"), sym("slen_v")], 3n]
        ],
        [
          sym("if"),
          [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
          [
            sym("$x9"),
            [sym("hl"), [sym("$x6"), [sym("-"), [sym("val->i64"), sym("hdr")], 2n], 8n]],
            [
              sym("call-void"),
              "rt_w1d_sb_charge",
              [sym("+"), 1n, [sym("shr"), [sym("+"), [sym("+"), sym("hl"), sym("slen")], 8n], 6n]]
            ]
          ]
        ],
        [
          sym("let*"),
          [
            [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 32n]],
            [
              sym("$x2"),
              sym("oh"),
              [sym("-"), [sym("val->i64"), sym("hdr")], 2n],
              sym("od"),
              [sym("-"), [sym("val->i64"), sym("data")], 2n],
              sym("oo"),
              [sym("-"), [sym("val->i64"), sym("out")], 2n]
            ]
          ],
          [
            sym("tailcall"),
            "rt_w1d_sha256_from_mid_raw",
            [sym("val->i64"), [sym("data"), "rt_d_sha_h0"]],
            sym("oh"),
            [sym("+"), [sym("+"), sym("od"), 16n], sym("off")],
            sym("slen"),
            0n,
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
          [
            sym("or"),
            [sym("!="), [sym("and"), sym("wh"), 7n], 2n],
            [sym("!="), [sym("and"), sym("wd"), 7n], 2n]
          ],
          "rt_w1d_err_not_str_val"
        ],
        [
          sym("$x16"),
          [
            sym("or"),
            [sym("!="), [sym("and"), sym("wo"), 7n], 0n],
            [sym("!="), [sym("and"), sym("wl"), 7n], 0n]
          ],
          "rt_w1d_err_not_num_val"
        ],
        [
          sym("$x8"),
          [
            sym("oh0"),
            [sym("-"), sym("wh"), 2n],
            sym("od0"),
            [sym("-"), sym("wd"), 2n],
            sym("off"),
            [sym("sar"), sym("wo"), 3n],
            sym("slen"),
            [sym("sar"), sym("wl"), 3n],
            sym("hlen"),
            [sym("$x6"), sym("oh0"), 8n],
            sym("dlen"),
            [sym("$x6"), sym("od0"), 8n]
          ],
          [
            sym("$x16"),
            [
              sym("or"),
              [sym("<"), sym("off"), 0n],
              [sym("<"), sym("slen"), 0n],
              [sym(">"), sym("off"), sym("dlen")],
              [sym(">"), sym("slen"), [sym("-"), sym("dlen"), sym("off")]],
              [sym(">"), [sym("+"), sym("hlen"), sym("slen")], 536870912n]
            ],
            "rt_w1d_sha256_slice_bad_arg"
          ],
          [
            sym("$x8"),
            [sym("hp0"), [sym("hp-get")], sym("lim"), [sym("hl-get")], sym("nxt"), [sym("+"), sym("hp0"), 56n]],
            [
              sym("$x16"),
              [
                sym("or"),
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
              [sym("$x3"), sym("op"), 0n, 14352n, 8n, 32n, 48n, 0n],
              [
                sym("tailcall"),
                "rt_w1d_sha256_from_mid_raw",
                [sym("val->i64"), [sym("data"), "rt_d_sha_h0"]],
                sym("oh0"),
                [sym("+"), [sym("+"), sym("od0"), 16n], sym("off")],
                sym("slen"),
                0n,
                sym("hp0")
              ]
            ]
          ]
        ]
      ]
    ]
  ];
}

/**
 * Sharded MADV_DONTDUMP cache acquisition and rollback helpers for QUIC v1 packet protection SecretSlots.
 * Bundle layout in SecretSlot `h`: `aead_key(16/32) || iv(12) || hp_key(16/32)` (44 B suite 1, 76 B suites 2..3).
 */
// local
function xaAirRtW1dSslotQuicCache(): unknown {
  return [[
    sym("routine"),
    "rt_w1d_sslot_gcm_abort",
    [[sym("ep"), sym("i64")]],
    sym("->"),
    null,
    [sym("attrs"), sym("noguard")],
    [sym("$x13"), sym("ep"), [sym("ret")]],
    [
      sym("let"),
      [[sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]],
      [sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
      [sym("store-rel"), sym("i64"), sym("e"), 0n, 0n],
      [sym("store-rel"), sym("i64"), sym("e"), 16n, 0n],
      [
        sym("$x9"),
        [sym("u"), [sym("-"), [sym("load"), sym("i64"), sym("e"), 32n], 1n]],
        [sym("store"), sym("i64"), sym("e"), 32n, sym("u")],
        [sym("$x13"), sym("u"), [sym("call-void"), "rt_w1d_sslot_ent_zero", sym("e")]]
      ],
      [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
    ]
  ], [sym("routine"), "rt_w1d_sslot_quic_acquire", [
    [sym("$x7"), sym("h"), sym("suite"), sym("fl")],
    [sym("rawbuf"), sym("ptr")],
    [sym("info"), sym("ptr")]
  ], sym("i64"), [sym("$x3"), sym("info"), 0n, 0n, 8n, 0n, 16n, 0n], [sym("$x14"), [sym("<="), sym("h"), 0n], -1n], [
    sym("let*"),
    [
      [
        sym("$x2"),
        sym("kl"),
        [sym("if"), [sym("=="), sym("suite"), 1n], 16n, 32n],
        sym("want"),
        [sym("+"), [sym("+"), sym("kl"), 12n], sym("kl")],
        sym("calg"),
        [sym("+"), 30n, sym("suite")],
        sym("idx"),
        [sym("and"), sym("h"), 4095n],
        sym("gen"),
        [sym("shr"), sym("h"), 12n]
      ],
      [sym("hdr"), sym("ptr"), [sym("i64->ptr"), [sym("call"), "rt_w1d_sslot_hdr"]]],
      [
        sym("$x2"),
        sym("tbl"),
        [sym("load-acq"), sym("i64"), sym("hdr"), 8n],
        sym("hasc"),
        0n,
        sym("x64p"),
        0n
      ]
    ],
    [
      sym("impl"),
      [sym("x86-64"), [sym("progn"), [sym("$x10"), sym("hasc"), 1n, sym("x64p"), 1n]]],
      [sym("aarch64"), [sym("set!"), sym("hasc"), 1n]],
      [sym("portable"), [sym("set!"), sym("hasc"), 0n]]
    ],
    [sym("$x14"), [sym("or"), [sym("<="), sym("gen"), 0n], [sym("=="), sym("tbl"), 0n]], -1n],
    [
      sym("let"),
      [[sym("sp"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("tbl"), [sym("shl"), sym("idx"), 7n]]]]],
      [
        sym("if"),
        [
          sym("and"),
          [sym("or"), [sym("=="), sym("suite"), 1n], [sym("=="), sym("suite"), 2n]],
          [sym("and"), [sym("!="), sym("hasc"), 0n], [sym("!="), [sym("and"), sym("fl"), 2n], 0n]]
        ],
        [
          sym("$x8"),
          [
            sym("c0"),
            [sym("load-acq"), sym("i64"), sym("hdr"), 32n],
            sym("ctbl"),
            [sym("$x12"), sym("c0"), sym("c0"), [sym("call"), "rt_w1d_sslot_gcm_table"]]
          ],
          [
            sym("$x12"),
            sym("ctbl"),
            [
              sym("$x9"),
              [sym("sh"), 0n, sym("st_p"), 1n, sym("k"), 0n],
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
                      [sym("and"), [sym("+"), [sym("shr"), sym("b"), 14n], [sym("shr"), sym("b"), 18n]], 15n]
                    ]
                  ],
                  [
                    sym("$x15"),
                    [sym("!="), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0n], 0n],
                    sym("st_p"),
                    0n
                  ]
                ]
              ],
              [
                sym("$x9"),
                [sym("sbase"), [sym("+"), sym("ctbl"), [sym("shl"), sym("sh"), 15n]]],
                [
                  sym("while"),
                  [sym("<"), sym("k"), 4n],
                  [
                    sym("let*"),
                    [
                      [
                        sym("ep"),
                        sym("i64"),
                        [
                          sym("+"),
                          sym("sbase"),
                          [sym("shl"), [sym("and"), [sym("+"), [sym("+"), sym("h"), sym("calg")], sym("k")], 15n], 11n]
                        ]
                      ],
                      [sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]
                    ],
                    [
                      sym("if"),
                      [
                        sym("and"),
                        [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 0n], sym("h")],
                        [
                          sym("and"),
                          [sym("=="), [sym("load"), sym("i64"), sym("e"), 8n], sym("calg")],
                          [
                            sym("and"),
                            [sym("=="), [sym("load"), sym("i64"), sym("e"), 24n], sym("fl")],
                            [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 16n], 2n]
                          ]
                        ]
                      ],
                      [
                        sym("$x12"),
                        sym("st_p"),
                        [
                          sym("if"),
                          [sym("=="), [sym("load"), sym("i64"), sym("sp"), 0n], sym("gen")],
                          [sym("progn"), [sym("$x3"), sym("info"), 0n, sym("ep"), 8n, 2n], [sym("ret"), 1n]],
                          [sym("ret"), -1n]
                        ],
                        [
                          sym("progn"),
                          [sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
                          [
                            sym("if"),
                            [
                              sym("and"),
                              [sym("=="), [sym("load"), sym("i64"), sym("e"), 0n], sym("h")],
                              [sym("and"), [sym("=="), [sym("load"), sym("i64"), sym("e"), 8n], sym("calg")], [sym("and"), [sym("=="), [sym("load"), sym("i64"), sym("e"), 24n], sym("fl")], [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 16n], 2n]]]
                            ],
                            [
                              sym("if"),
                              [sym("=="), [sym("load-acq"), sym("i64"), sym("sp"), 0n], sym("gen")],
                              [sym("progn"), [sym("store"), sym("i64"), sym("e"), 32n, [sym("+"), [sym("load"), sym("i64"), sym("e"), 32n], 1n]], [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")], [sym("$x3"), sym("info"), 0n, sym("ep"), 8n, 2n], [sym("ret"), 1n]],
                              [sym("progn"), [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")], [sym("ret"), -1n]]
                            ]
                          ],
                          [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
                        ]
                      ]
                    ]
                  ],
                  [sym("$x23"), sym("k"), 1n]
                ],
                [sym("$x14"), [sym("!="), [sym("call"), "rt_w1d_sslot_meta_len", sym("h")], sym("want")], -1n],
                [sym("call-void"), "rt_w1d_sslot_mark_shard", sym("sh")],
                [sym("set!"), sym("k"), 0n],
                [
                  sym("while"),
                  [sym("<"), sym("k"), 4n],
                  [
                    sym("let*"),
                    [
                      [
                        sym("ep"),
                        sym("i64"),
                        [
                          sym("+"),
                          sym("sbase"),
                          [sym("shl"), [sym("and"), [sym("+"), [sym("+"), sym("h"), sym("calg")], sym("k")], 15n], 11n]
                        ]
                      ],
                      [sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]
                    ],
                    [
                      sym("$x11"),
                      [sym("=="), [sym("load-acq"), sym("i64"), sym("e"), 32n], 0n],
                      [sym("call-void"), "rt_w1d_sslot_ent_lock", sym("e")],
                      [
                        sym("$x13"),
                        [sym("load"), sym("i64"), sym("e"), 32n],
                        [
                          sym("$x9"),
                          [sym("got"), [sym("call"), "rt_w1d_sslot_read", sym("h"), sym("rawbuf")]],
                          [
                            sym("if"),
                            [
                              sym("and"),
                              [sym("=="), sym("got"), sym("want")],
                              [sym("=="), [sym("load-acq"), sym("i64"), sym("sp"), 0n], sym("gen")]
                            ],
                            [
                              sym("progn"),
                              [sym("$x12"), [sym("load"), sym("i64"), sym("e"), 16n], [sym("call-void"), "rt_w1d_sslot_ent_zero", sym("e")]],
                              [sym("$x3"), sym("e"), 8n, sym("calg"), 24n, sym("fl"), 32n, 1n],
                              [sym("memcpy"), [sym("ptr+"), sym("e"), 40n], [sym("ptr+"), sym("rawbuf"), sym("kl")], 12n],
                              [sym("if"), [sym("or"), [sym("=="), sym("suite"), 2n], [sym("=="), sym("x64p"), 0n]], [sym("memcpy"), [sym("ptr+"), sym("e"), 1600n], [sym("ptr+"), sym("rawbuf"), [sym("+"), sym("kl"), 12n]], sym("kl")]],
                              [sym("store-rel"), sym("i64"), sym("e"), 16n, 1n],
                              [sym("store-rel"), sym("i64"), sym("e"), 0n, sym("h")],
                              [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")],
                              [sym("$x3"), sym("info"), 0n, sym("ep"), 8n, 1n, 16n, [sym("ptr->i64"), sym("rawbuf")]],
                              [sym("ret"), 1n]
                            ],
                            [
                              sym("progn"),
                              [sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96n],
                              [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")],
                              [sym("ret"), -1n]
                            ]
                          ]
                        ]
                      ],
                      [sym("call-void"), "rt_w1d_sslot_ent_unlock", sym("e")]
                    ]
                  ],
                  [sym("$x23"), sym("k"), 1n]
                ]
              ]
            ]
          ]
        ]
      ],
      [
        sym("$x9"),
        [sym("bp"), [sym("call"), "rt_w1d_sslot_borrow", sym("h"), sym("want"), sym("rawbuf")]],
        [sym("$x14"), [sym("=="), sym("bp"), 0n], -1n],
        [sym("store"), sym("i64"), sym("info"), 16n, sym("bp")],
        [sym("ret"), 1n]
      ]
    ]
  ]]];
}

/** RFC 9001 Section 5 header protection (AES-128/256-ECB & ChaCha20), AEAD slow dispatch, and RFC 9000 App A.3 PN. */
// local
function xaAirRtW1dSslotQuicOps(): unknown {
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
          [sym("+"), sym("largest"), 1n],
          sym("pn_win"),
          [sym("shl"), 1n, [sym("shl"), sym("pn_len"), 3n]],
          sym("pn_hwin"),
          [sym("shr"), sym("pn_win"), 1n],
          sym("pn_mask"),
          [sym("-"), sym("pn_win"), 1n],
          sym("lim"),
          [sym("shl"), 1n, 62n],
          sym("cand"),
          [
            sym("or"),
            [sym("and"), sym("exp_pn"), [sym("xor"), sym("pn_mask"), -1n]],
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
      null,
      [sym("attrs"), sym("noguard")],
      [
        sym("if"),
        [sym("or"), [sym("=="), sym("suite"), 1n], [sym("=="), sym("suite"), 2n]],
        [
          sym("$x9"),
          [sym("c5"), 0n],
          [
            sym("impl"),
            [sym("x86-64"), [sym("set!"), sym("c5"), 1n]],
            [sym("aarch64"), [sym("set!"), sym("c5"), 1n]],
            [sym("portable"), [sym("set!"), sym("c5"), 0n]]
          ],
          [
            sym("if"),
            [
              sym("and"),
              [sym("!="), [sym("and"), sym("fl"), 2n], 0n],
              [sym("!="), sym("c5"), 0n],
              [sym("!="), sym("cep"), 0n]
            ],
            [
              sym("let"),
              [[sym("ctx"), sym("ptr"), [sym("alloca"), 40n]]],
              [
                sym("$x3"),
                sym("ctx"),
                0n,
                sym("hpp"),
                8n,
                sym("samplep"),
                16n,
                sym("maskp"),
                24n,
                [sym("+"), sym("cep"), 1536n],
                32n,
                sym("cmode")
              ],
              [
                sym("if"),
                [sym("=="), sym("suite"), 1n],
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
                [sym("and"), [sym("!="), sym("cep"), 0n], [sym("=="), sym("cmode"), 2n]],
                [sym("+"), sym("cep"), 1600n],
                sym("hpp")
              ]
            ],
            [
              sym("$x12"),
              [sym("and"), sym("fl"), 2n],
              [
                sym("let"),
                [[sym("ctx"), sym("ptr"), [sym("alloca"), 40n]]],
                [sym("$x3"), sym("ctx"), 0n, sym("kp_use"), 8n, sym("samplep"), 16n, sym("maskp"), 24n, 0n, 32n, 0n],
                [
                  sym("if"),
                  [sym("=="), sym("suite"), 1n],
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
                  [sym("if"), [sym("=="), sym("suite"), 1n], 10n, 14n],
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
            [sym("zext"), sym("i64"), [sym("load"), sym("i32"), [sym("i64->ptr"), sym("samplep")], 0n]]
          ],
          [sym("blk"), sym("ptr"), [sym("alloca"), 64n]]
        ],
        [
          sym("call-void"),
          "rt_w1d_chacha20_block_hw",
          sym("hpp"),
          [sym("+"), sym("samplep"), 4n],
          sym("ctr"),
          [sym("ptr->i64"), sym("blk")],
          sym("fl")
        ],
        [
          sym("store"),
          sym("i64"),
          [sym("i64->ptr"), sym("maskp")],
          0n,
          [sym("load"), sym("i64"), sym("blk"), 0n]
        ],
        [sym("call-void"), "rt_w1d_aead_zero_buf", sym("blk"), 64n]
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
        [sym("or"), [sym("=="), sym("suite"), 1n], [sym("=="), sym("suite"), 2n]],
        [
          sym("let"),
          [[sym("ctx"), sym("ptr"), [sym("alloca"), 112n]]],
          [
            sym("$x3"),
            sym("ctx"),
            0n,
            sym("kp"),
            8n,
            sym("np"),
            16n,
            sym("ap"),
            24n,
            sym("alen"),
            32n,
            sym("ip"),
            40n,
            sym("plen"),
            48n,
            sym("op"),
            56n,
            sym("tagp"),
            64n,
            sym("isdec"),
            72n,
            sym("fl"),
            80n,
            12n,
            88n,
            sym("cep"),
            96n,
            sym("cmode"),
            104n,
            0n
          ],
          [
            sym("$x12"),
            [sym("and"), sym("fl"), 2n],
            [
              sym("if"),
              [sym("=="), sym("suite"), 1n],
              [sym("ret"), [sym("call"), "rt_aead_aes128_gcm_hw", [sym("ptr->i64"), sym("ctx")]]],
              [sym("ret"), [sym("call"), "rt_aead_aes256_gcm_hw", [sym("ptr->i64"), sym("ctx")]]]
            ],
            [
              sym("ret"),
              [sym("call"), "rt_w1d_aes_gcm_sw", sym("ctx"), [sym("if"), [sym("=="), sym("suite"), 1n], 10n, 14n]]
            ]
          ]
        ]
      ],
      [
        sym("$x12"),
        [sym("and"), sym("fl"), 68n],
        [
          sym("let"),
          [[sym("ctx"), sym("ptr"), [sym("alloca"), 88n]]],
          [sym("call-void"), "rt_w1d_cc_ctx_init", sym("ctx"), sym("kp"), sym("np"), sym("ap"), sym("alen")],
          [
            sym("ret"),
            [sym("call"), "rt_w1d_cc_aead_hw", sym("ctx"), sym("ip"), sym("plen"), sym("op"), sym("isdec")]
          ]
        ]
      ],
      [
        sym("let"),
        [[sym("otk"), sym("ptr"), [sym("alloca"), 64n]], [sym("ok"), sym("i64"), 0n]],
        [sym("call-void"), "rt_w1d_chacha20_block_sw", sym("kp"), sym("np"), 0n, sym("otk")],
        [
          sym("$x13"),
          sym("isdec"),
          [
            sym("progn"),
            [
              sym("if"),
              [sym(">"), sym("plen"), 0n],
              [
                sym("call-void"),
                "rt_w1d_chacha20_xor_sw",
                sym("kp"),
                sym("np"),
                1n,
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
            [sym("set!"), sym("ok"), 1n]
          ],
          [
            sym("let"),
            [[sym("tag"), sym("ptr"), [sym("alloca"), 16n]]],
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
              [sym("=="), [sym("call"), "rt_w1d_aead_tag_eq", [sym("ptr->i64"), sym("tag")], sym("tagp")], 1n],
              [
                sym("if"),
                [sym(">"), sym("plen"), 0n],
                [
                  sym("call-void"),
                  "rt_w1d_chacha20_xor_sw",
                  sym("kp"),
                  sym("np"),
                  1n,
                  sym("ip"),
                  sym("plen"),
                  sym("op")
                ]
              ],
              [sym("set!"), sym("ok"), 1n]
            ],
            [sym("call-void"), "rt_w1d_aead_zero_buf", sym("tag"), 16n]
          ]
        ],
        [sym("call-void"), "rt_w1d_aead_zero_buf", sym("otk"), 64n],
        [sym("ret"), sym("ok")]
      ]
    ]
  ];
}

/** Raw-pointer QUIC v1 packet seal executor (`rt_w1d_sslot_quic_seal_exec`). */
// local
function xaAirRtW1dSslotQuicSealExec(): unknown {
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
    [sym("rawbuf"), sym("ptr"), [sym("alloca"), 96n]],
    [sym("info"), sym("ptr"), [sym("alloca"), 24n]],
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
  ], [sym("$x14"), [sym("<"), sym("acq"), 0n], -1n], [
    sym("let*"),
    [
      [
        sym("$x2"),
        sym("cep"),
        [sym("load"), sym("i64"), sym("info"), 0n],
        sym("cmode"),
        [sym("load"), sym("i64"), sym("info"), 8n],
        sym("basep"),
        [sym("load"), sym("i64"), sym("info"), 16n],
        sym("kl"),
        [sym("if"), [sym("=="), sym("suite"), 1n], 16n, 32n],
        sym("kp"),
        [sym("if"), [sym("=="), sym("cmode"), 2n], 0n, sym("basep")],
        sym("ivp"),
        [
          sym("if"),
          [sym("=="), sym("cmode"), 2n],
          [sym("+"), sym("cep"), 40n],
          [sym("+"), sym("basep"), sym("kl")]
        ],
        sym("hpp"),
        [
          sym("if"),
          [sym("=="), sym("cmode"), 2n],
          [sym("+"), sym("cep"), 1600n],
          [sym("+"), sym("basep"), [sym("+"), sym("kl"), 12n]]
        ],
        sym("hdr_len"),
        [sym("+"), sym("pn_off"), sym("pn_len")]
      ],
      [sym("optr"), sym("ptr"), [sym("i64->ptr"), sym("op")]],
      [sym("iv"), sym("ptr"), [sym("i64->ptr"), sym("ivp")]],
      [
        sym("b0"),
        sym("i64"),
        [sym("or"), [sym("and"), [sym("$x5"), sym("optr"), 0n], 252n], [sym("-"), sym("pn_len"), 1n]]
      ],
      [sym("nonce"), sym("ptr"), [sym("alloca"), 16n]],
      [sym("mask"), sym("ptr"), [sym("alloca"), 16n]],
      [sym("$x2"), sym("ok"), 0n, sym("mc"), 0n]
    ],
    [sym("$x4"), sym("optr"), 0n, sym("b0")],
    [
      sym("if"),
      [sym("=="), sym("pn_len"), 4n],
      [
        sym("store"),
        sym("i32"),
        [sym("i64->ptr"), [sym("+"), sym("op"), sym("pn_off")]],
        0n,
        [sym("bswap32"), [sym("trunc"), sym("i32"), sym("pn")]]
      ],
      [
        sym("$x9"),
        [sym("j"), 0n],
        [
          sym("while"),
          [sym("<"), sym("j"), sym("pn_len")],
          [
            sym("$x4"),
            [sym("i64->ptr"), [sym("+"), sym("op"), [sym("+"), sym("pn_off"), sym("j")]]],
            0n,
            [
              sym("and"),
              [sym("shr"), sym("pn"), [sym("shl"), [sym("-"), [sym("-"), sym("pn_len"), 1n], sym("j")], 3n]],
              255n
            ]
          ],
          [sym("$x23"), sym("j"), 1n]
        ]
      ]
    ],
    [sym("store"), sym("i32"), sym("nonce"), 0n, [sym("load"), sym("i32"), sym("iv"), 0n]],
    [
      sym("store"),
      sym("i32"),
      sym("nonce"),
      4n,
      [
        sym("trunc"),
        sym("i32"),
        [
          sym("xor"),
          [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 4n]],
          [
            sym("zext"),
            sym("i64"),
            [sym("bswap32"), [sym("trunc"), sym("i32"), [sym("shr"), sym("pn"), 32n]]]
          ]
        ]
      ]
    ],
    [
      sym("store"),
      sym("i32"),
      sym("nonce"),
      8n,
      [
        sym("trunc"),
        sym("i32"),
        [
          sym("xor"),
          [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 8n]],
          [sym("zext"), sym("i64"), [sym("bswap32"), [sym("trunc"), sym("i32"), sym("pn")]]]
        ]
      ]
    ],
    [
      sym("if"),
      [
        sym("and"),
        [sym("or"), [sym("=="), sym("suite"), 1n], [sym("=="), sym("suite"), 2n]],
        [sym("!="), [sym("and"), sym("fl"), 2n], 0n]
      ],
      [
        sym("let"),
        [[sym("ctx"), sym("ptr"), [sym("alloca"), 112n]]],
        [
          sym("$x3"),
          sym("ctx"),
          0n,
          sym("kp"),
          8n,
          [sym("ptr->i64"), sym("nonce")],
          16n,
          sym("op"),
          24n,
          sym("hdr_len"),
          32n,
          sym("ip"),
          40n,
          sym("pt_len"),
          48n,
          [sym("+"), sym("op"), sym("hdr_len")],
          56n,
          [sym("+"), sym("op"), [sym("+"), sym("hdr_len"), sym("pt_len")]],
          64n,
          0n,
          72n,
          sym("fl"),
          80n,
          12n,
          88n,
          sym("cep"),
          96n,
          sym("cmode"),
          104n,
          0n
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
          0n
        ]
      ]
    ],
    [
      sym("if"),
      [sym("=="), sym("ok"), 1n],
      [
        sym("$x9"),
        [sym("b0_mask"), [sym("-"), 31n, [sym("and"), [sym("shr"), sym("b0"), 3n], 16n]], sym("c5"), 0n],
        [
          sym("impl"),
          [sym("x86-64"), [sym("set!"), sym("c5"), 1n]],
          [sym("aarch64"), [sym("set!"), sym("c5"), 1n]],
          [sym("portable"), [sym("set!"), sym("c5"), 0n]]
        ],
        [
          sym("if"),
          [
            sym("and"),
            [sym("or"), [sym("=="), sym("suite"), 1n], [sym("=="), sym("suite"), 2n]],
            [
              sym("and"),
              [sym("!="), [sym("and"), sym("fl"), 2n], 0n],
              [sym("and"), [sym("!="), sym("c5"), 0n], [sym("!="), sym("cep"), 0n]]
            ]
          ],
          [
            sym("let"),
            [[sym("ectx"), sym("ptr"), [sym("alloca"), 40n]]],
            [
              sym("$x3"),
              sym("ectx"),
              0n,
              sym("hpp"),
              8n,
              [sym("+"), sym("op"), [sym("+"), sym("pn_off"), 4n]],
              16n,
              [sym("ptr->i64"), sym("mask")],
              24n,
              [sym("+"), sym("cep"), 1536n],
              32n,
              sym("cmode")
            ],
            [
              sym("if"),
              [sym("=="), sym("suite"), 1n],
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
            [sym("+"), sym("op"), [sym("+"), sym("pn_off"), 4n]],
            [sym("ptr->i64"), sym("mask")]
          ]
        ],
        [
          sym("$x4"),
          sym("optr"),
          0n,
          [sym("xor"), sym("b0"), [sym("and"), [sym("$x5"), sym("mask"), 0n], sym("b0_mask")]]
        ],
        [
          sym("if"),
          [sym("=="), sym("pn_len"), 4n],
          [
            sym("let"),
            [[sym("pptr"), sym("ptr"), [sym("i64->ptr"), [sym("+"), sym("op"), sym("pn_off")]]]],
            [
              sym("store"),
              sym("i32"),
              sym("pptr"),
              0n,
              [
                sym("trunc"),
                sym("i32"),
                [
                  sym("xor"),
                  [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("pptr"), 0n]],
                  [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("mask"), 1n]]
                ]
              ]
            ]
          ],
          [
            sym("$x9"),
            [sym("j"), 0n],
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
                  [sym("cur"), sym("i64"), [sym("$x5"), sym("pptr"), 0n]]
                ],
                [
                  sym("$x4"),
                  sym("pptr"),
                  0n,
                  [sym("xor"), sym("cur"), [sym("$x5"), sym("mask"), [sym("+"), 1n, sym("j")]]]
                ]
              ],
              [sym("$x23"), sym("j"), 1n]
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
        [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0n]]
      ]
    ],
    [
      sym("if"),
      [
        sym("and"),
        [sym("!="), sym("cep"), 0n],
        [sym("or"), [sym("!="), sym("cmode"), 2n], [sym("!="), sym("mc"), 0n]]
      ],
      [
        sym("if"),
        [sym("and"), [sym("=="), sym("cmode"), 1n], [sym("!="), sym("ok"), 1n]],
        [sym("call-void"), "rt_w1d_sslot_gcm_abort", sym("cep")],
        [sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
      ]
    ],
    [
      sym("if"),
      [sym("=="), sym("basep"), [sym("ptr->i64"), sym("rawbuf")]],
      [sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96n]
    ],
    [sym("store-rel"), sym("i64"), sym("nonce"), 0n, 0n],
    [sym("store-rel"), sym("i64"), sym("nonce"), 8n, 0n],
    [sym("store-rel"), sym("i64"), sym("mask"), 0n, 0n],
    [sym("store-rel"), sym("i64"), sym("mask"), 8n, 0n],
    [sym("ret"), sym("ok")]
  ]]]];
}

/** Zero-allocation QUIC v1 packet seal builtin entrypoints (`secret-slot-quic-1rtt-seal-into`). */
// local
function xaAirRtW1dSslotQuicSealInto(): unknown {
  return [[
    sym("routine"),
    "rt_w1d_sslot_quic_seal_into",
    [
      [sym("affine"), sym("i64")],
      [sym("pkt"), sym("val")],
      [sym("suitev"), sym("val")],
      [sym("hv"), sym("val")],
      [sym("pnv"), sym("val")],
      [sym("pnoffv"), sym("val")],
      [sym("pnlenv"), sym("val")],
      [sym("pt"), sym("val")],
      [sym("ptlenv"), sym("val")]
    ],
    sym("->"),
    [sym("val")],
    [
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
      [sym("$x16"), [sym("!="), [sym("and"), sym("dw"), 7n], 5n], "rt_w1d_err_not_u8v_val", sym("dw")],
      [
        sym("$x16"),
        [sym("!="), [sym("and"), [sym("$x6"), sym("dw"), -5n], 248n], 248n],
        "rt_w1d_err_not_u8v_val",
        sym("dw")
      ],
      [sym("$x16"), [sym("!="), [sym("and"), sym("sw"), 7n], 5n], "rt_w1d_err_not_u8v_val", sym("sw")],
      [
        sym("$x16"),
        [sym("!="), [sym("and"), [sym("$x6"), sym("sw"), -5n], 248n], 248n],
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
            7n
          ],
          0n
        ],
        [sym("call-void"), "rt_err_not_num"],
        [sym("ret"), [null]]
      ],
      [
        sym("$x8"),
        [
          sym("pn"),
          [sym("call"), "rt_w1d_val_to_i64", sym("pnv")],
          sym("suite"),
          [sym("sar"), sym("ws"), 3n],
          sym("h"),
          [sym("sar"), sym("wh"), 3n],
          sym("pn_off"),
          [sym("sar"), sym("wo"), 3n],
          sym("pn_len"),
          [sym("sar"), sym("wl"), 3n],
          sym("pt_len"),
          [sym("sar"), sym("wpl"), 3n],
          sym("dlen"),
          [sym("$x6"), sym("dw"), 3n],
          sym("srclen"),
          [sym("$x6"), sym("sw"), 3n],
          sym("same"),
          [sym("if"), [sym("=="), sym("dw"), sym("sw")], 1n, 0n],
          sym("u32lim"),
          [sym("shl"), 1n, 32n]
        ],
        [
          sym("$x11"),
          [
            sym("or"),
            [sym("<"), sym("suite"), 1n],
            [sym(">"), sym("suite"), 3n],
            [sym("<"), sym("pn"), 0n],
            [sym(">="), sym("pn"), [sym("shl"), 1n, 62n]]
          ],
          [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
          [sym("ret"), [null]]
        ],
        [
          sym("$x16"),
          [
            sym("or"),
            [sym("<"), sym("pn_off"), 1n],
            [sym("<"), sym("pn_len"), 1n],
            [sym(">"), sym("pn_len"), 4n],
            [sym("<"), sym("pt_len"), 0n],
            [sym("<"), [sym("+"), sym("pn_len"), sym("pt_len")], 4n]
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
              [sym("ret"), [null]]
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
            [sym("ret"), [null]]
          ],
          [
            sym("$x16"),
            [
              sym("or"),
              [sym("<"), [sym("-"), sym("dlen"), sym("hdr_len")], 16n],
              [sym(">"), sym("pt_len"), [sym("-"), [sym("-"), sym("dlen"), sym("hdr_len")], 16n]]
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
              0n,
              sym("obj"),
              0n,
              sym("dobj"),
              [sym("-"), [sym("val->i64"), sym("pkt")], 5n]
            ],
            [
              sym("$x15"),
              [
                sym("and"),
                [sym("!="), sym("affine"), 0n],
                [sym("!="), sym("sb"), 2n],
                [
                  sym("or"),
                  [
                    sym("and"),
                    [sym("=="), [sym("tc-load"), sym("arena-base")], 0n],
                    [
                      sym("and"),
                      [sym("u>="), sym("dobj"), [sym("tc-load"), sym("nursery-start")]],
                      [sym("u<"), sym("dobj"), [sym("tc-load"), sym("nursery-end")]]
                    ]
                  ],
                  [sym("=="), [sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1n]
                ]
              ],
              sym("reuse"),
              1n
            ],
            [
              sym("if"),
              [sym("=="), sym("sb"), 2n],
              [
                sym("call-void"),
                "rt_w1d_sb_charge",
                [
                  sym("+"),
                  [sym("+"), 2n, [sym("shr"), [sym("+"), sym("hdr_len"), sym("pt_len")], 4n]],
                  [sym("$x13"), sym("reuse"), [sym("shr"), [sym("and"), [sym("+"), sym("dlen"), 23n], -8n], 6n], 0n]
                ]
              ]
            ],
            [
              sym("if"),
              [sym("=="), sym("reuse"), 1n],
              [sym("set!"), sym("obj"), [sym("-"), [sym("val->i64"), sym("pkt")], 5n]],
              [
                sym("$x9"),
                [sym("total"), [sym("and"), [sym("+"), sym("dlen"), 23n], -8n]],
                [sym("set!"), sym("obj"), [sym("call"), "rt_alloc", sym("total")]],
                [
                  sym("$x9"),
                  [sym("dsrc"), [sym("-"), [sym("val->i64"), sym("pkt")], 5n]],
                  [
                    sym("memcpy"),
                    [sym("i64->ptr"), [sym("+"), sym("obj"), 8n]],
                    [sym("i64->ptr"), [sym("+"), sym("dsrc"), 8n]],
                    [sym("-"), sym("total"), 8n]
                  ],
                  [
                    sym("store"),
                    sym("i64"),
                    [sym("i64->ptr"), sym("obj")],
                    0n,
                    [sym("and"), [sym("$x6"), sym("dsrc"), 0n], -5n]
                  ]
                ]
              ]
            ],
            [
              sym("let*"),
              [
                [sym("res"), sym("val"), [sym("i64->val"), [sym("or"), sym("obj"), 5n]]],
                [
                  sym("$x2"),
                  sym("ip"),
                  [
                    sym("+"),
                    [sym("+"), [sym("val->i64"), sym("pt")], 11n],
                    [sym("if"), [sym("=="), sym("same"), 1n], sym("hdr_len"), 0n]
                  ],
                  sym("op"),
                  [sym("+"), [sym("val->i64"), sym("res")], 11n],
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
                [sym("!="), sym("rc"), 1n],
                [
                  sym("$x13"),
                  sym("rc"),
                  [
                    sym("call-void"),
                    "rt_w1d_sslot_zero_bytes",
                    [sym("i64->ptr"), sym("op")],
                    [sym("+"), sym("hdr_len"), [sym("+"), sym("pt_len"), 16n]]
                  ]
                ],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                [sym("ret"), [null]]
              ],
              [sym("ret"), sym("res")]
            ]
          ]
        ]
      ]
    ]
  ], [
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
      0n,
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
      1n,
      sym("pkt"),
      sym("suite"),
      sym("h"),
      sym("pn"),
      sym("pnoff"),
      sym("pnlen"),
      sym("pt"),
      sym("ptlen")
    ]
  ]];
}

/** Raw-pointer QUIC v1 packet open executor (`rt_w1d_sslot_quic_open_exec`). */
// local
function xaAirRtW1dSslotQuicOpenExec(): unknown {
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
    [sym("rawbuf"), sym("ptr"), [sym("alloca"), 96n]],
    [sym("info"), sym("ptr"), [sym("alloca"), 24n]],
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
  ], [sym("$x14"), [sym("<"), sym("acq"), 0n], -1n], [
    sym("let*"),
    [
      [
        sym("$x2"),
        sym("cep"),
        [sym("load"), sym("i64"), sym("info"), 0n],
        sym("cmode"),
        [sym("load"), sym("i64"), sym("info"), 8n],
        sym("basep"),
        [sym("load"), sym("i64"), sym("info"), 16n],
        sym("kl"),
        [sym("if"), [sym("=="), sym("suite"), 1n], 16n, 32n],
        sym("kp"),
        [sym("if"), [sym("=="), sym("cmode"), 2n], 0n, sym("basep")],
        sym("ivp"),
        [
          sym("if"),
          [sym("=="), sym("cmode"), 2n],
          [sym("+"), sym("cep"), 40n],
          [sym("+"), sym("basep"), sym("kl")]
        ],
        sym("hpp"),
        [
          sym("if"),
          [sym("=="), sym("cmode"), 2n],
          [sym("+"), sym("cep"), 1600n],
          [sym("+"), sym("basep"), [sym("+"), sym("kl"), 12n]]
        ]
      ],
      [sym("nonce"), sym("ptr"), [sym("alloca"), 16n]],
      [sym("mask"), sym("ptr"), [sym("alloca"), 16n]],
      [sym("sptr"), sym("ptr"), [sym("i64->ptr"), sym("sp")]],
      [sym("optr"), sym("ptr"), [sym("i64->ptr"), sym("op")]],
      [sym("iv"), sym("ptr"), [sym("i64->ptr"), sym("ivp")]],
      [sym("c5"), sym("i64"), 0n]
    ],
    [
      sym("impl"),
      [sym("x86-64"), [sym("set!"), sym("c5"), 1n]],
      [sym("aarch64"), [sym("set!"), sym("c5"), 1n]],
      [sym("portable"), [sym("set!"), sym("c5"), 0n]]
    ],
    [
      sym("if"),
      [
        sym("and"),
        [sym("or"), [sym("=="), sym("suite"), 1n], [sym("=="), sym("suite"), 2n]],
        [
          sym("and"),
          [sym("!="), [sym("and"), sym("fl"), 2n], 0n],
          [sym("and"), [sym("!="), sym("c5"), 0n], [sym("!="), sym("cep"), 0n]]
        ]
      ],
      [
        sym("let"),
        [[sym("ectx"), sym("ptr"), [sym("alloca"), 40n]]],
        [
          sym("$x3"),
          sym("ectx"),
          0n,
          sym("hpp"),
          8n,
          [sym("+"), sym("sp"), [sym("+"), sym("pn_off"), 4n]],
          16n,
          [sym("ptr->i64"), sym("mask")],
          24n,
          [sym("+"), sym("cep"), 1536n],
          32n,
          sym("cmode")
        ],
        [
          sym("if"),
          [sym("=="), sym("suite"), 1n],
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
        [sym("+"), sym("sp"), [sym("+"), sym("pn_off"), 4n]],
        [sym("ptr->i64"), sym("mask")]
      ]
    ],
    [
      sym("$x8"),
      [
        sym("prot_b0"),
        [sym("$x5"), sym("sptr"), 0n],
        sym("b0_mask"),
        [sym("-"), 31n, [sym("and"), [sym("shr"), sym("prot_b0"), 3n], 16n]],
        sym("b0"),
        [sym("xor"), sym("prot_b0"), [sym("and"), [sym("$x5"), sym("mask"), 0n], sym("b0_mask")]],
        sym("pn_len"),
        [sym("+"), [sym("and"), sym("b0"), 3n], 1n],
        sym("hdr_len"),
        [sym("+"), sym("pn_off"), sym("pn_len")],
        sym("pt_len"),
        [sym("-"), [sym("-"), sym("pkt_len"), sym("hdr_len")], 16n],
        sym("trunc_pn"),
        0n
      ],
      [
        sym("if"),
        [sym("and"), [sym("!="), sym("op"), sym("sp")], [sym(">"), sym("pn_off"), 1n]],
        [
          sym("memcpy"),
          [sym("i64->ptr"), [sym("+"), sym("op"), 1n]],
          [sym("i64->ptr"), [sym("+"), sym("sp"), 1n]],
          [sym("-"), sym("pn_off"), 1n]
        ]
      ],
      [sym("$x4"), sym("optr"), 0n, sym("b0")],
      [
        sym("if"),
        [sym("=="), sym("pn_len"), 4n],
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
                    [sym("load"), sym("i32"), [sym("i64->ptr"), [sym("+"), sym("sp"), sym("pn_off")]], 0n]
                  ],
                  [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("mask"), 1n]]
                ]
              ]
            ]
          ],
          [
            sym("store"),
            sym("i32"),
            [sym("i64->ptr"), [sym("+"), sym("op"), sym("pn_off")]],
            0n,
            sym("pnb32")
          ],
          [sym("set!"), sym("trunc_pn"), [sym("zext"), sym("i64"), [sym("bswap32"), sym("pnb32")]]]
        ],
        [
          sym("$x9"),
          [sym("j"), 0n],
          [
            sym("while"),
            [sym("<"), sym("j"), sym("pn_len")],
            [
              sym("$x9"),
              [
                sym("pnb"),
                [
                  sym("xor"),
                  [sym("$x5"), [sym("i64->ptr"), [sym("+"), sym("sp"), [sym("+"), sym("pn_off"), sym("j")]]], 0n],
                  [sym("$x5"), sym("mask"), [sym("+"), 1n, sym("j")]]
                ]
              ],
              [sym("set!"), sym("trunc_pn"), [sym("or"), [sym("shl"), sym("trunc_pn"), 8n], sym("pnb")]],
              [
                sym("$x4"),
                [sym("i64->ptr"), [sym("+"), sym("op"), [sym("+"), sym("pn_off"), sym("j")]]],
                0n,
                sym("pnb")
              ]
            ],
            [sym("$x23"), sym("j"), 1n]
          ]
        ]
      ],
      [
        sym("$x8"),
        [
          sym("full_pn"),
          [sym("call"), "rt_w1d_sslot_quic_decode_pn", sym("largest"), sym("trunc_pn"), sym("pn_len")],
          sym("ok"),
          0n,
          sym("aead_ran"),
          0n,
          sym("mc"),
          0n
        ],
        [
          sym("$x11"),
          [sym("and"), [sym(">="), sym("full_pn"), 0n], [sym("<"), sym("full_pn"), [sym("shl"), 1n, 62n]]],
          [sym("store"), sym("i32"), sym("nonce"), 0n, [sym("load"), sym("i32"), sym("iv"), 0n]],
          [
            sym("store"),
            sym("i32"),
            sym("nonce"),
            4n,
            [
              sym("trunc"),
              sym("i32"),
              [
                sym("xor"),
                [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 4n]],
                [
                  sym("zext"),
                  sym("i64"),
                  [sym("bswap32"), [sym("trunc"), sym("i32"), [sym("shr"), sym("full_pn"), 32n]]]
                ]
              ]
            ]
          ],
          [
            sym("store"),
            sym("i32"),
            sym("nonce"),
            8n,
            [
              sym("trunc"),
              sym("i32"),
              [
                sym("xor"),
                [sym("zext"), sym("i64"), [sym("load"), sym("i32"), sym("iv"), 8n]],
                [sym("zext"), sym("i64"), [sym("bswap32"), [sym("trunc"), sym("i32"), sym("full_pn")]]]
              ]
            ]
          ],
          [
            sym("if"),
            [
              sym("and"),
              [sym("or"), [sym("=="), sym("suite"), 1n], [sym("=="), sym("suite"), 2n]],
              [sym("!="), [sym("and"), sym("fl"), 2n], 0n]
            ],
            [
              sym("let"),
              [[sym("ctx"), sym("ptr"), [sym("alloca"), 112n]]],
              [
                sym("$x3"),
                sym("ctx"),
                0n,
                sym("kp"),
                8n,
                [sym("ptr->i64"), sym("nonce")],
                16n,
                sym("op"),
                24n,
                sym("hdr_len"),
                32n,
                [sym("+"), sym("sp"), sym("hdr_len")],
                40n,
                sym("pt_len"),
                48n,
                [sym("+"), sym("op"), sym("hdr_len")],
                56n,
                [sym("+"), sym("sp"), [sym("+"), sym("hdr_len"), sym("pt_len")]],
                64n,
                1n,
                72n,
                sym("fl"),
                80n,
                12n,
                88n,
                sym("cep"),
                96n,
                sym("cmode"),
                104n,
                0n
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
                1n
              ]
            ]
          ],
          [sym("set!"), sym("aead_ran"), 1n]
        ],
        [
          sym("impl"),
          [sym("wasm32"), [sym("progn")]],
          [
            sym("portable"),
            [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0n]]
          ]
        ],
        [
          sym("if"),
          [
            sym("and"),
            [sym("!="), sym("cep"), 0n],
            [sym("or"), [sym("!="), sym("cmode"), 2n], [sym("!="), sym("mc"), 0n]]
          ],
          [
            sym("if"),
            [sym("and"), [sym("=="), sym("cmode"), 1n], [sym("=="), sym("aead_ran"), 0n]],
            [sym("call-void"), "rt_w1d_sslot_gcm_abort", sym("cep")],
            [sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
          ]
        ],
        [
          sym("if"),
          [sym("=="), sym("basep"), [sym("ptr->i64"), sym("rawbuf")]],
          [sym("call-void"), "rt_w1d_aead_zero_buf", sym("rawbuf"), 96n]
        ],
        [sym("store-rel"), sym("i64"), sym("nonce"), 0n, 0n],
        [sym("store-rel"), sym("i64"), sym("nonce"), 8n, 0n],
        [sym("store-rel"), sym("i64"), sym("mask"), 0n, 0n],
        [sym("store-rel"), sym("i64"), sym("mask"), 8n, 0n],
        [
          sym("$x11"),
          [sym("=="), sym("ok"), 1n],
          [
            sym("store"),
            sym("i64"),
            [sym("i64->ptr"), [sym("+"), sym("op"), [sym("-"), sym("pkt_len"), 16n]]],
            0n,
            sym("full_pn")
          ],
          [
            sym("store"),
            sym("i32"),
            [sym("i64->ptr"), [sym("+"), sym("op"), [sym("-"), sym("pkt_len"), 8n]]],
            0n,
            [sym("trunc"), sym("i32"), sym("hdr_len")]
          ],
          [
            sym("store"),
            sym("i32"),
            [sym("i64->ptr"), [sym("+"), sym("op"), [sym("-"), sym("pkt_len"), 4n]]],
            0n,
            [sym("trunc"), sym("i32"), sym("pt_len")]
          ],
          [sym("ret"), 1n]
        ],
        [sym("call-void"), "rt_w1d_sslot_zero_bytes", sym("optr"), sym("pkt_len")],
        [sym("ret"), 0n]
      ]
    ]
  ]]]];
}

/** Zero-allocation QUIC v1 packet open builtin entrypoints (`secret-slot-quic-1rtt-open-into`). */
// local
function xaAirRtW1dSslotQuicOpenInto(): unknown {
  return [
    [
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
        [sym("$x16"), [sym("!="), [sym("and"), sym("dw"), 7n], 5n], "rt_w1d_err_not_u8v_val", sym("dw")],
        [
          sym("$x16"),
          [sym("!="), [sym("and"), [sym("$x6"), sym("dw"), -5n], 248n], 248n],
          "rt_w1d_err_not_u8v_val",
          sym("dw")
        ],
        [sym("$x16"), [sym("!="), [sym("and"), sym("sw"), 7n], 5n], "rt_w1d_err_not_u8v_val", sym("sw")],
        [
          sym("$x16"),
          [sym("!="), [sym("and"), [sym("$x6"), sym("sw"), -5n], 248n], 248n],
          "rt_w1d_err_not_u8v_val",
          sym("sw")
        ],
        [
          sym("$x11"),
          [
            sym("!="),
            [sym("and"), [sym("or"), [sym("or"), sym("ws"), sym("wh")], [sym("or"), sym("wo"), sym("wl")]], 7n],
            0n
          ],
          [sym("call-void"), "rt_err_not_num"],
          [sym("ret"), [null]]
        ],
        [
          sym("$x8"),
          [
            sym("largest"),
            [sym("call"), "rt_w1d_val_to_i64", sym("largestv")],
            sym("suite"),
            [sym("sar"), sym("ws"), 3n],
            sym("h"),
            [sym("sar"), sym("wh"), 3n],
            sym("pn_off"),
            [sym("sar"), sym("wo"), 3n],
            sym("pkt_len"),
            [sym("sar"), sym("wl"), 3n],
            sym("dlen"),
            [sym("$x6"), sym("dw"), 3n],
            sym("srclen"),
            [sym("$x6"), sym("sw"), 3n],
            sym("u32lim"),
            [sym("shl"), 1n, 32n]
          ],
          [
            sym("$x11"),
            [
              sym("or"),
              [sym("<"), sym("suite"), 1n],
              [sym(">"), sym("suite"), 3n],
              [sym("<"), sym("largest"), -1n],
              [sym(">="), sym("largest"), [sym("shl"), 1n, 62n]]
            ],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
            [sym("ret"), [null]]
          ],
          [
            sym("$x16"),
            [
              sym("or"),
              [sym("<"), sym("pn_off"), 1n],
              [sym("<"), sym("pkt_len"), 0n],
              [sym(">"), sym("pkt_len"), sym("srclen")],
              [sym(">"), sym("pkt_len"), sym("dlen")]
            ],
            "rt_prim_oob_val"
          ],
          [
            sym("$x11"),
            [
              sym("or"),
              [sym(">="), sym("pn_off"), [sym("-"), sym("u32lim"), 4n]],
              [sym(">="), sym("pkt_len"), sym("u32lim")]
            ],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_aead_too_long"]],
            [sym("ret"), [null]]
          ],
          [
            sym("$x9"),
            [
              sym("sb"),
              [sym("tc-load"), sym("sandbox")],
              sym("reuse"),
              0n,
              sym("obj"),
              0n,
              sym("dobj"),
              [sym("-"), [sym("val->i64"), sym("dst")], 5n]
            ],
            [
              sym("$x15"),
              [
                sym("and"),
                [sym("!="), sym("affine"), 0n],
                [sym("!="), sym("sb"), 2n],
                [
                  sym("or"),
                  [
                    sym("and"),
                    [sym("=="), [sym("tc-load"), sym("arena-base")], 0n],
                    [
                      sym("and"),
                      [sym("u>="), sym("dobj"), [sym("tc-load"), sym("nursery-start")]],
                      [sym("u<"), sym("dobj"), [sym("tc-load"), sym("nursery-end")]]
                    ]
                  ],
                  [sym("=="), [sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1n]
                ]
              ],
              sym("reuse"),
              1n
            ],
            [
              sym("$x11"),
              [
                sym("or"),
                [sym("<"), sym("pkt_len"), 21n],
                [sym(">"), sym("pn_off"), [sym("-"), sym("pkt_len"), 20n]]
              ],
              [
                sym("if"),
                [sym("and"), [sym("=="), sym("reuse"), 1n], [sym(">"), sym("pkt_len"), 0n]],
                [
                  sym("call-void"),
                  "rt_w1d_sslot_zero_bytes",
                  [sym("i64->ptr"), [sym("+"), [sym("val->i64"), sym("dst")], 11n]],
                  sym("pkt_len")
                ]
              ],
              [sym("ret"), [null]]
            ],
            [
              sym("if"),
              [sym("=="), sym("sb"), 2n],
              [
                sym("call-void"),
                "rt_w1d_sb_charge",
                [
                  sym("+"),
                  [sym("+"), 2n, [sym("shr"), sym("pkt_len"), 4n]],
                  [sym("$x13"), sym("reuse"), [sym("shr"), [sym("and"), [sym("+"), sym("dlen"), 23n], -8n], 6n], 0n]
                ]
              ]
            ],
            [
              sym("if"),
              [sym("=="), sym("reuse"), 1n],
              [sym("set!"), sym("obj"), [sym("-"), [sym("val->i64"), sym("dst")], 5n]],
              [
                sym("$x9"),
                [sym("total"), [sym("and"), [sym("+"), sym("dlen"), 23n], -8n]],
                [sym("set!"), sym("obj"), [sym("call"), "rt_alloc", sym("total")]],
                [
                  sym("$x9"),
                  [sym("dsrc"), [sym("-"), [sym("val->i64"), sym("dst")], 5n]],
                  [
                    sym("memcpy"),
                    [sym("i64->ptr"), [sym("+"), sym("obj"), 8n]],
                    [sym("i64->ptr"), [sym("+"), sym("dsrc"), 8n]],
                    [sym("-"), sym("total"), 8n]
                  ],
                  [
                    sym("store"),
                    sym("i64"),
                    [sym("i64->ptr"), sym("obj")],
                    0n,
                    [sym("and"), [sym("$x6"), sym("dsrc"), 0n], -5n]
                  ]
                ]
              ]
            ],
            [
              sym("let*"),
              [
                [sym("res"), sym("val"), [sym("i64->val"), [sym("or"), sym("obj"), 5n]]],
                [
                  sym("$x2"),
                  sym("sp"),
                  [sym("+"), [sym("val->i64"), sym("pkt")], 11n],
                  sym("op"),
                  [sym("+"), [sym("val->i64"), sym("res")], 11n],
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
                [sym("<"), sym("rc"), 0n],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                [sym("ret"), [null]]
              ],
              [sym("$x14"), [sym("=="), sym("rc"), 1n], sym("res")],
              [sym("ret"), [null]]
            ]
          ]
        ]
      ]
    ],
    [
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
        0n,
        sym("dst"),
        sym("suite"),
        sym("h"),
        sym("largest"),
        sym("pnoff"),
        sym("pkt"),
        sym("pktlen")
      ]
    ],
    [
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
        1n,
        sym("dst"),
        sym("suite"),
        sym("h"),
        sym("largest"),
        sym("pnoff"),
        sym("pkt"),
        sym("pktlen")
      ]
    ]
  ];
}

/** Pre-expanded HW AES-GCM cache-HIT dispatcher + fast SecretSlot AES-128/256-ECB raw and string builtins. */
// local
function xaAirRtW1dSslotEcbRoutines(): unknown {
  return [
    [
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
            [sym("and"), [sym("=="), sym("cmode"), 2n], [sym("<"), sym("plen"), 256n]],
            [
              sym("if"),
              [sym("=="), sym("alg"), 1n],
              [sym("ret"), [sym("call"), "rt_aead_aes128_gcm_fast_hw", [sym("ptr->i64"), sym("ctx")]]],
              [sym("ret"), [sym("call"), "rt_aead_aes256_gcm_fast_hw", [sym("ptr->i64"), sym("ctx")]]]
            ]
          ]
        ],
        [sym("portable"), [sym("progn")]]
      ],
      [
        sym("if"),
        [sym("=="), sym("alg"), 1n],
        [sym("ret"), [sym("call"), "rt_aead_aes128_gcm_hw", [sym("ptr->i64"), sym("ctx")]]],
        [sym("ret"), [sym("call"), "rt_aead_aes256_gcm_hw", [sym("ptr->i64"), sym("ctx")]]]
      ]
    ],
    [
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
            [sym("if"), [sym("=="), sym("alg"), 5n], 16n, 32n],
            sym("nr"),
            [sym("if"), [sym("=="), sym("alg"), 5n], 10n, 14n]
          ],
          [sym("kbuf"), sym("ptr"), [sym("alloca"), 96n]],
          [sym("info"), sym("ptr"), [sym("alloca"), 16n]],
          [sym("c5"), sym("i64"), 0n]
        ],
        [
          sym("impl"),
          [sym("x86-64"), [sym("set!"), sym("c5"), 1n]],
          [sym("aarch64"), [sym("set!"), sym("c5"), 1n]],
          [sym("portable"), [sym("set!"), sym("c5"), 0n]]
        ],
        [
          sym("if"),
          [sym("and"), [sym("!="), [sym("and"), sym("fl"), 2n], 0n], [sym("!="), sym("c5"), 0n]],
          [
            sym("$x9"),
            [
              sym("klen"),
              [sym("call"), "rt_w1d_sslot_gcm_acquire", sym("h"), sym("alg"), sym("fl"), sym("kbuf"), sym("info")]
            ],
            [
              sym("$x11"),
              [sym("!="), sym("klen"), sym("wantk")],
              [sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 96n],
              [sym("ret"), -1n]
            ],
            [
              sym("let"),
              [
                [
                  sym("$x2"),
                  sym("cep"),
                  [sym("load"), sym("i64"), sym("info"), 0n],
                  sym("cmode"),
                  [sym("load"), sym("i64"), sym("info"), 8n]
                ],
                [sym("ctx"), sym("ptr"), [sym("alloca"), 40n]],
                [sym("mc"), sym("i64"), 0n]
              ],
              [
                sym("$x3"),
                sym("ctx"),
                0n,
                [sym("ptr->i64"), sym("kbuf")],
                8n,
                sym("bp"),
                16n,
                sym("op"),
                24n,
                sym("cep"),
                32n,
                sym("cmode")
              ],
              [
                sym("if"),
                [sym("=="), sym("alg"), 5n],
                [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ctx")]],
                [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ctx")]]
              ],
              [
                sym("impl"),
                [sym("wasm32"), [sym("progn")]],
                [
                  sym("portable"),
                  [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0n]]
                ]
              ],
              [
                sym("if"),
                [
                  sym("and"),
                  [sym("!="), sym("cep"), 0n],
                  [sym("or"), [sym("!="), sym("cmode"), 2n], [sym("!="), sym("mc"), 0n]]
                ],
                [sym("call-void"), "rt_w1d_sslot_gcm_release", sym("cep"), sym("cmode")]
              ],
              [
                sym("if"),
                [sym("!="), sym("cmode"), 2n],
                [sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 32n]
              ],
              [sym("ret"), 1n]
            ]
          ]
        ],
        [
          sym("$x9"),
          [sym("kp"), [sym("call"), "rt_w1d_sslot_borrow", sym("h"), sym("wantk"), sym("kbuf")]],
          [sym("$x14"), [sym("=="), sym("kp"), 0n], -1n],
          [
            sym("$x12"),
            [sym("and"), sym("fl"), 2n],
            [
              sym("let"),
              [[sym("ctx"), sym("ptr"), [sym("alloca"), 40n]]],
              [sym("$x3"), sym("ctx"), 0n, sym("kp"), 8n, sym("bp"), 16n, sym("op"), 24n, 0n, 32n, 0n],
              [
                sym("if"),
                [sym("=="), sym("alg"), 5n],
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
            [sym("call-void"), "rt_w1d_aead_zero_buf", sym("kbuf"), 32n]
          ],
          [sym("ret"), 1n]
        ]
      ]
    ],
    [
      sym("routine"),
      "rt_w1d_sslot_ecb_exec",
      [[sym("$x7"), sym("alg"), sym("h"), sym("bp"), sym("op"), sym("olen")]],
      sym("i64"),
      [sym("$x14"), [sym("<="), sym("h"), 0n], -1n],
      [
        sym("$x8"),
        [
          sym("f0"),
          [
            sym("load-acq"),
            sym("i64"),
            [sym("i64->ptr"), [sym("val->i64"), [sym("data"), "rt_d_aead_hw_flags"]]],
            0n
          ],
          sym("fl"),
          [sym("$x12"), sym("f0"), sym("f0"), [sym("call"), "rt_w1d_aead_hw_flags"]],
          sym("fast_arch"),
          0n,
          sym("mc"),
          1n
        ],
        [
          sym("impl"),
          [sym("x86-64"), [sym("set!"), sym("fast_arch"), 1n]],
          [sym("aarch64"), [sym("set!"), sym("fast_arch"), 1n]],
          [sym("portable"), [sym("set!"), sym("fast_arch"), 0n]]
        ],
        [
          sym("impl"),
          [sym("wasm32"), [sym("progn")]],
          [
            sym("portable"),
            [sym("set!"), sym("mc"), [sym("$x6"), [sym("sym-addr"), "rt_multicore_active"], 0n]]
          ]
        ],
        [
          sym("if"),
          [
            sym("and"),
            [sym("!="), sym("fast_arch"), 0n],
            [sym("=="), sym("mc"), 0n],
            [sym("!="), [sym("and"), sym("fl"), 2n], 0n]
          ],
          [
            sym("let*"),
            [
              [sym("hdr"), sym("ptr"), [sym("i64->ptr"), [sym("call"), "rt_w1d_sslot_hdr"]]],
              [
                sym("$x2"),
                sym("ctbl"),
                [sym("load-acq"), sym("i64"), sym("hdr"), 32n],
                sym("tbl"),
                [sym("load-acq"), sym("i64"), sym("hdr"), 8n]
              ]
            ],
            [
              sym("if"),
              [sym("and"), [sym("!="), sym("ctbl"), 0n], [sym("!="), sym("tbl"), 0n]],
              [
                sym("$x9"),
                [sym("sh"), 0n],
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
                        [sym("and"), [sym("+"), [sym("shr"), sym("b"), 14n], [sym("shr"), sym("b"), 18n]], 15n]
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
                        [sym("+"), sym("ctbl"), [sym("shl"), sym("sh"), 15n]],
                        [sym("shl"), [sym("and"), [sym("+"), sym("h"), sym("alg")], 15n], 11n]
                      ]
                    ],
                    [sym("e"), sym("ptr"), [sym("i64->ptr"), sym("ep")]]
                  ],
                  [
                    sym("if"),
                    [
                      sym("and"),
                      [sym("=="), [sym("load"), sym("i64"), sym("e"), 0n], sym("h")],
                      [sym("=="), [sym("load"), sym("i64"), sym("e"), 8n], sym("alg")],
                      [sym("=="), [sym("load"), sym("i64"), sym("e"), 24n], sym("fl")],
                      [sym("=="), [sym("load"), sym("i64"), sym("e"), 16n], 2n]
                    ],
                    [
                      sym("let"),
                      [
                        [
                          sym("sp"),
                          sym("ptr"),
                          [sym("i64->ptr"), [sym("+"), sym("tbl"), [sym("shl"), [sym("and"), sym("h"), 4095n], 7n]]]
                        ]
                      ],
                      [
                        sym("if"),
                        [sym("=="), [sym("load"), sym("i64"), sym("sp"), 0n], [sym("shr"), sym("h"), 12n]],
                        [
                          sym("let"),
                          [[sym("ctx"), sym("ptr"), [sym("alloca"), 40n]]],
                          [
                            sym("$x3"),
                            sym("ctx"),
                            0n,
                            0n,
                            8n,
                            sym("bp"),
                            16n,
                            sym("op"),
                            24n,
                            sym("ep"),
                            32n,
                            [sym("if"), [sym("=="), sym("olen"), 5n], 6n, 2n]
                          ],
                          [
                            sym("if"),
                            [sym("=="), sym("alg"), 5n],
                            [sym("call"), "rt_aead_aes128_ecb_hw", [sym("ptr->i64"), sym("ctx")]],
                            [sym("call"), "rt_aead_aes256_ecb_hw", [sym("ptr->i64"), sym("ctx")]]
                          ],
                          [sym("ret"), 1n]
                        ],
                        [sym("ret"), -1n]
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
          [sym("=="), sym("olen"), 16n],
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
              [sym("tmp"), sym("ptr"), [sym("alloca"), 16n]],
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
              [sym("<"), sym("rc"), 0n],
              [sym("call-void"), "rt_w1d_aead_zero_buf", sym("tmp"), 16n],
              [sym("ret"), -1n]
            ],
            [
              sym("store"),
              sym("i32"),
              [sym("i64->ptr"), sym("op")],
              0n,
              [sym("load"), sym("i32"), sym("tmp"), 0n]
            ],
            [
              sym("store"),
              sym("i8"),
              [sym("i64->ptr"), sym("op")],
              4n,
              [sym("load"), sym("i8"), sym("tmp"), 4n]
            ],
            [sym("call-void"), "rt_w1d_aead_zero_buf", sym("tmp"), 16n],
            [sym("ret"), 1n]
          ]
        ]
      ]
    ],
    [
      sym("routine"),
      "rt_w1d_sslot_ecb_str_slow",
      [[sym("$x7"), sym("alg"), sym("h")], [sym("blk"), sym("val")]],
      sym("->"),
      [sym("val")],
      [sym("attrs"), sym("noguard"), sym("noinline")],
      [
        sym("if"),
        [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
        [sym("call-void"), "rt_w1d_sb_charge", 4n]
      ],
      [
        sym("let*"),
        [
          [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", 16n]],
          [
            sym("rc"),
            sym("i64"),
            [
              sym("call"),
              "rt_w1d_sslot_ecb_exec",
              sym("alg"),
              sym("h"),
              [sym("+"), [sym("-"), [sym("val->i64"), sym("blk")], 2n], 16n],
              [sym("+"), [sym("-"), [sym("val->i64"), sym("out")], 2n], 16n],
              16n
            ]
          ]
        ],
        [
          sym("$x11"),
          [sym("<"), sym("rc"), 0n],
          [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
          [sym("ret"), [null]]
        ],
        [sym("ret"), sym("out")]
      ]
    ],
    [
      sym("routine"),
      "rt_w1d_sslot_ecb_str",
      [[sym("alg"), sym("i64")], [sym("hv"), sym("val")], [sym("blk"), sym("val")]],
      sym("val"),
      [
        sym("$x9"),
        [sym("wh"), [sym("val->i64"), sym("hv")], sym("wb"), [sym("val->i64"), sym("blk")]],
        [
          sym("$x11"),
          [sym("!="), [sym("and"), sym("wh"), 7n], 0n],
          [sym("call-void"), "rt_err_not_num"],
          [sym("ret"), [null]]
        ],
        [
          sym("$x11"),
          [sym("!="), [sym("and"), sym("wb"), 7n], 2n],
          [sym("call-void"), "rt_err_not_str"],
          [sym("ret"), [null]]
        ],
        [
          sym("$x11"),
          [sym("!="), [sym("$x6"), [sym("-"), sym("wb"), 2n], 8n], 16n],
          [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
          [sym("ret"), [null]]
        ],
        [
          sym("$x8"),
          [
            sym("h"),
            [sym("sar"), sym("wh"), 3n],
            sym("hp0"),
            [sym("hp-get")],
            sym("lim"),
            [sym("hl-get")],
            sym("nxt"),
            [sym("+"), sym("hp0"), 40n]
          ],
          [
            sym("$x16"),
            [
              sym("or"),
              [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
              [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
            [sym("$x3"), sym("op"), 0n, 10256n, 8n, 16n, 32n, 0n],
            [
              sym("$x11"),
              [
                sym("<"),
                [
                  sym("call"),
                  "rt_w1d_sslot_ecb_exec",
                  sym("alg"),
                  sym("h"),
                  [sym("+"), [sym("-"), sym("wb"), 2n], 16n],
                  [sym("+"), sym("hp0"), 16n],
                  16n
                ],
                0n
              ],
              [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
              [sym("ret"), [null]]
            ],
            [sym("ret"), [sym("i64->val"), [sym("or"), sym("hp0"), 2n]]]
          ]
        ]
      ]
    ],
    [
      sym("routine"),
      "rt_b_secret_slot_aes256_ecb",
      [[sym("hv"), sym("val")], [sym("blk"), sym("val")]],
      sym("val"),
      [sym("tailcall"), "rt_w1d_sslot_ecb_str", 6n, sym("hv"), sym("blk")]
    ]
  ];
}

/** Zero-allocation FBIP `!u8-vec` SecretSlot ECB/HP & word builtins (`secret-slot-aes{128,256}-ecb-into`, `-ecb-u64`, `-hp-mask5`). */
// local
function xaAirRtW1dSslotEcbIntoRoutines(): unknown {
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
            [sym("!="), [sym("and"), sym("dw"), 7n], 5n],
            [sym("!="), [sym("and"), [sym("$x6"), sym("dw"), -5n], 248n], 248n]
          ],
          "rt_w1d_err_not_u8v_val",
          sym("dw")
        ],
        [
          sym("$x16"),
          [
            sym("or"),
            [sym("!="), [sym("and"), sym("sw"), 7n], 5n],
            [sym("!="), [sym("and"), [sym("$x6"), sym("sw"), -5n], 248n], 248n]
          ],
          "rt_w1d_err_not_u8v_val",
          sym("sw")
        ],
        [
          sym("$x11"),
          [sym("!="), [sym("and"), [sym("or"), sym("wh"), sym("wo")], 7n], 0n],
          [sym("call-void"), "rt_err_not_num"],
          [sym("ret"), [null]]
        ],
        [
          sym("$x9"),
          [
            sym("h"),
            [sym("sar"), sym("wh"), 3n],
            sym("olen"),
            [sym("sar"), sym("wo"), 3n],
            sym("dlen"),
            [sym("$x6"), sym("dw"), 3n],
            sym("slen"),
            [sym("$x6"), sym("sw"), 3n]
          ],
          [
            sym("$x11"),
            [sym("and"), [sym("!="), sym("olen"), 5n], [sym("!="), sym("olen"), 16n]],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
            [sym("ret"), [null]]
          ],
          [
            sym("$x16"),
            [sym("or"), [sym("<"), sym("slen"), 16n], [sym("<"), sym("dlen"), sym("olen")]],
            "rt_prim_oob_val"
          ],
          [
            sym("$x9"),
            [
              sym("sb"),
              [sym("tc-load"), sym("sandbox")],
              sym("reuse"),
              0n,
              sym("obj"),
              0n,
              sym("dobj"),
              [sym("-"), [sym("val->i64"), sym("dst")], 5n]
            ],
            [
              sym("$x15"),
              [
                sym("and"),
                [sym("!="), sym("affine"), 0n],
                [sym("!="), sym("sb"), 2n],
                [
                  sym("or"),
                  [
                    sym("and"),
                    [sym("=="), [sym("tc-load"), sym("arena-base")], 0n],
                    [
                      sym("and"),
                      [sym("u>="), sym("dobj"), [sym("tc-load"), sym("nursery-start")]],
                      [sym("u<"), sym("dobj"), [sym("tc-load"), sym("nursery-end")]]
                    ]
                  ],
                  [sym("=="), [sym("call"), "rt_w1d_vec_writable", sym("dobj")], 1n]
                ]
              ],
              sym("reuse"),
              1n
            ],
            [
              sym("if"),
              [sym("=="), sym("sb"), 2n],
              [
                sym("call-void"),
                "rt_w1d_sb_charge",
                [
                  sym("+"),
                  4n,
                  [sym("$x13"), sym("reuse"), [sym("shr"), [sym("and"), [sym("+"), sym("dlen"), 23n], -8n], 6n], 0n]
                ]
              ]
            ],
            [
              sym("if"),
              [sym("=="), sym("reuse"), 1n],
              [sym("set!"), sym("obj"), [sym("-"), [sym("val->i64"), sym("dst")], 5n]],
              [
                sym("$x9"),
                [sym("total"), [sym("and"), [sym("+"), sym("dlen"), 23n], -8n]],
                [sym("set!"), sym("obj"), [sym("call"), "rt_alloc", sym("total")]],
                [
                  sym("$x9"),
                  [sym("dsrc"), [sym("-"), [sym("val->i64"), sym("dst")], 5n]],
                  [
                    sym("memcpy"),
                    [sym("i64->ptr"), [sym("+"), sym("obj"), 8n]],
                    [sym("i64->ptr"), [sym("+"), sym("dsrc"), 8n]],
                    [sym("-"), sym("total"), 8n]
                  ],
                  [
                    sym("store"),
                    sym("i64"),
                    [sym("i64->ptr"), sym("obj")],
                    0n,
                    [sym("and"), [sym("$x6"), sym("dsrc"), 0n], -5n]
                  ]
                ]
              ]
            ],
            [
              sym("let"),
              [[sym("res"), sym("val"), [sym("i64->val"), [sym("or"), sym("obj"), 5n]]]],
              [
                sym("$x11"),
                [
                  sym("<"),
                  [
                    sym("call"),
                    "rt_w1d_sslot_ecb_exec",
                    sym("alg"),
                    sym("h"),
                    [sym("+"), [sym("val->i64"), sym("src")], 11n],
                    [sym("+"), [sym("val->i64"), sym("res")], 11n],
                    sym("olen")
                  ],
                  0n
                ],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                [sym("ret"), [null]]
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
      [sym("tailcall"), "rt_w1d_sslot_ecb_into", 0n, 5n, sym("dst"), sym("h"), sym("src"), sym("olen")]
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
      [sym("tailcall"), "rt_w1d_sslot_ecb_into", 1n, 5n, sym("dst"), sym("h"), sym("src"), sym("olen")]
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
      [sym("tailcall"), "rt_w1d_sslot_ecb_into", 0n, 6n, sym("dst"), sym("h"), sym("src"), sym("olen")]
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
      [sym("tailcall"), "rt_w1d_sslot_ecb_into", 1n, 6n, sym("dst"), sym("h"), sym("src"), sym("olen")]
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
          [sym("!="), [sym("and"), [sym("or"), sym("wh"), sym("wo")], 7n], 0n],
          [sym("call-void"), "rt_err_not_num"],
          [sym("ret"), [null]]
        ],
        [
          sym("$x9"),
          [sym("tag"), [sym("and"), sym("ws"), 7n], sym("slen"), 0n, sym("sbase"), 0n],
          [
            sym("if"),
            [sym("=="), sym("tag"), 2n],
            [
              sym("progn"),
              [
                sym("$x10"),
                sym("slen"),
                [sym("$x6"), [sym("-"), sym("ws"), 2n], 8n],
                sym("sbase"),
                [sym("+"), [sym("-"), sym("ws"), 2n], 16n]
              ]
            ],
            [
              sym("if"),
              [
                sym("and"),
                [sym("=="), sym("tag"), 5n],
                [sym("=="), [sym("and"), [sym("$x6"), sym("ws"), -5n], 248n], 248n]
              ],
              [
                sym("progn"),
                [sym("$x10"), sym("slen"), [sym("$x6"), sym("ws"), 3n], sym("sbase"), [sym("+"), sym("ws"), 11n]]
              ],
              [
                sym("progn"),
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                [sym("ret"), [null]]
              ]
            ]
          ],
          [
            sym("$x9"),
            [sym("h"), [sym("sar"), sym("wh"), 3n], sym("off"), [sym("sar"), sym("wo"), 3n]],
            [
              sym("$x16"),
              [
                sym("or"),
                [sym("<"), sym("off"), 0n],
                [sym("<"), sym("slen"), 16n],
                [sym(">"), sym("off"), [sym("-"), sym("slen"), 16n]]
              ],
              "rt_prim_oob_val"
            ],
            [
              sym("if"),
              [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
              [sym("call-void"), "rt_w1d_sb_charge", 4n]
            ],
            [
              sym("let"),
              [[sym("out16"), sym("ptr"), [sym("alloca"), 16n]]],
              [sym("$x3"), sym("out16"), 0n, 0n, 8n, 0n],
              [
                sym("$x9"),
                [
                  sym("rc"),
                  [
                    sym("call"),
                    "rt_w1d_sslot_ecb_exec",
                    5n,
                    sym("h"),
                    [sym("+"), sym("sbase"), sym("off")],
                    [sym("ptr->i64"), sym("out16")],
                    [sym("$x12"), sym("mask5"), 5n, 16n]
                  ],
                  sym("w"),
                  [sym("load"), sym("i64"), sym("out16"), 0n]
                ],
                [sym("store-rel"), sym("i64"), sym("out16"), 0n, 0n],
                [sym("store-rel"), sym("i64"), sym("out16"), 8n, 0n],
                [sym("fence")],
                [
                  sym("$x11"),
                  [sym("<"), sym("rc"), 0n],
                  [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_sslot_bad"]],
                  [sym("ret"), [null]]
                ],
                [
                  sym("$x12"),
                  sym("mask5"),
                  [sym("ret"), [sym("fix-word"), [sym("shl"), [sym("and"), sym("w"), 1099511627775n], 3n]]],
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
      [sym("tailcall"), "rt_w1d_sslot_ecb_word", 0n, sym("hv"), sym("src"), sym("offv")]
    ],
    [
      sym("routine"),
      "rt_b_secret_slot_aes128_hp_mask5",
      [[sym("hv"), sym("val")], [sym("src"), sym("val")], [sym("offv"), sym("val")]],
      sym("val"),
      [sym("tailcall"), "rt_w1d_sslot_ecb_word", 1n, sym("hv"), sym("src"), sym("offv")]
    ]
  ];
}

/** Native fast stack-only HKDF-SHA256 expand and TLS 1.3 HKDF-Expand-Label string builtins. */
// local
function xaAirRtW1dHkdfBuiltins(): unknown {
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
        [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
        [
          sym("$x8"),
          [
            sym("p0"),
            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("prk")], 2n], 8n],
            sym("i0"),
            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("info")], 2n], 8n]
          ],
          [
            sym("call-void"),
            "rt_w1d_sb_charge",
            [
              sym("+"),
              2n,
              [
                sym("shr"),
                [
                  sym("+"),
                  [sym("if"), [sym(">"), sym("p0"), 64n], sym("p0"), 0n],
                  [sym("*"), [sym("shr"), [sym("+"), sym("olen"), 31n], 5n], [sym("+"), sym("i0"), 64n]]
                ],
                6n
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
            [sym("-"), [sym("val->i64"), sym("prk")], 2n],
            sym("ik"),
            [sym("-"), [sym("val->i64"), sym("info")], 2n]
          ]
        ],
        [
          sym("$x11"),
          [
            sym("<"),
            [
              sym("call"),
              "rt_zc_hkdf_sha256_expand_raw",
              [sym("+"), sym("pk"), 16n],
              [sym("$x6"), sym("pk"), 8n],
              [sym("+"), sym("ik"), 16n],
              [sym("$x6"), sym("ik"), 8n],
              [sym("+"), [sym("-"), [sym("val->i64"), sym("out")], 2n], 16n],
              sym("olen")
            ],
            0n
          ],
          [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
          [sym("ret"), [null]]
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
          [
            sym("or"),
            [sym("!="), [sym("and"), sym("wp"), 7n], 2n],
            [sym("!="), [sym("and"), sym("wi"), 7n], 2n]
          ],
          "rt_w1d_err_not_str_val"
        ],
        [
          sym("$x11"),
          [sym("!="), [sym("and"), sym("wo"), 7n], 0n],
          [sym("call-void"), "rt_err_not_num"],
          [sym("ret"), [null]]
        ],
        [
          sym("$x9"),
          [sym("olen"), [sym("sar"), sym("wo"), 3n]],
          [
            sym("$x11"),
            [sym("or"), [sym("<"), sym("olen"), 0n], [sym(">"), sym("olen"), 8160n]],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
            [sym("ret"), [null]]
          ],
          [
            sym("$x8"),
            [
              sym("total"),
              [sym("and"), [sym("+"), sym("olen"), 24n], -8n],
              sym("hp0"),
              [sym("hp-get")],
              sym("nxt"),
              [sym("+"), sym("hp0"), sym("total")]
            ],
            [
              sym("$x16"),
              [
                sym("or"),
                [sym(">"), sym("olen"), 256n],
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
                [sym("$x2"), sym("pk"), [sym("-"), sym("wp"), 2n], sym("ik"), [sym("-"), sym("wi"), 2n]]
              ],
              [
                sym("$x3"),
                sym("op"),
                0n,
                [sym("or"), [sym("shl"), sym("total"), 8n], 16n],
                8n,
                sym("olen"),
                [sym("-"), sym("total"), 8n],
                0n
              ],
              [
                sym("$x11"),
                [
                  sym("<"),
                  [
                    sym("call"),
                    "rt_zc_hkdf_sha256_expand_raw",
                    [sym("+"), sym("pk"), 16n],
                    [sym("$x6"), sym("pk"), 8n],
                    [sym("+"), sym("ik"), 16n],
                    [sym("$x6"), sym("ik"), 8n],
                    [sym("+"), sym("hp0"), 16n],
                    sym("olen")
                  ],
                  0n
                ],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                [sym("ret"), [null]]
              ],
              [sym("ret"), [sym("i64->val"), [sym("or"), sym("hp0"), 2n]]]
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
        [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
        [
          sym("$x8"),
          [
            sym("s0"),
            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("sec")], 2n], 8n],
            sym("l0"),
            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("lbl")], 2n], 8n],
            sym("c0"),
            [sym("$x6"), [sym("-"), [sym("val->i64"), sym("ctx")], 2n], 8n]
          ],
          [
            sym("call-void"),
            "rt_w1d_sb_charge",
            [
              sym("+"),
              3n,
              [
                sym("shr"),
                [
                  sym("+"),
                  [sym("if"), [sym(">"), sym("s0"), 64n], sym("s0"), 0n],
                  [
                    sym("*"),
                    [sym("shr"), [sym("+"), sym("olen"), 31n], 5n],
                    [sym("+"), [sym("+"), sym("l0"), sym("c0")], 74n]
                  ]
                ],
                6n
              ]
            ]
          ]
        ]
      ],
      [
        sym("let*"),
        [
          [sym("out"), sym("val"), [sym("call"), "rt_str_alloc", sym("olen")]],
          [sym("args"), sym("ptr"), [sym("alloca"), 64n]],
          [
            sym("$x2"),
            sym("sk"),
            [sym("-"), [sym("val->i64"), sym("sec")], 2n],
            sym("lk"),
            [sym("-"), [sym("val->i64"), sym("lbl")], 2n],
            sym("ck"),
            [sym("-"), [sym("val->i64"), sym("ctx")], 2n]
          ]
        ],
        [
          sym("$x3"),
          sym("args"),
          0n,
          [sym("+"), sym("sk"), 16n],
          8n,
          [sym("$x6"), sym("sk"), 8n],
          16n,
          [sym("+"), sym("lk"), 16n],
          24n,
          [sym("$x6"), sym("lk"), 8n],
          32n,
          [sym("+"), sym("ck"), 16n],
          40n,
          [sym("$x6"), sym("ck"), 8n],
          48n,
          [sym("+"), [sym("-"), [sym("val->i64"), sym("out")], 2n], 16n],
          56n,
          sym("olen")
        ],
        [
          sym("$x11"),
          [sym("<"), [sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", sym("args")], 0n],
          [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
          [sym("ret"), [null]]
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
            [sym("!="), [sym("and"), sym("ws"), 7n], 2n],
            [
              sym("or"),
              [sym("!="), [sym("and"), sym("wl"), 7n], 2n],
              [sym("!="), [sym("and"), sym("wc"), 7n], 2n]
            ]
          ],
          "rt_w1d_err_not_str_val"
        ],
        [
          sym("$x11"),
          [sym("!="), [sym("and"), sym("wo"), 7n], 0n],
          [sym("call-void"), "rt_err_not_num"],
          [sym("ret"), [null]]
        ],
        [
          sym("$x8"),
          [
            sym("olen"),
            [sym("sar"), sym("wo"), 3n],
            sym("sk"),
            [sym("-"), sym("ws"), 2n],
            sym("lk"),
            [sym("-"), sym("wl"), 2n],
            sym("ck"),
            [sym("-"), sym("wc"), 2n],
            sym("llen"),
            [sym("$x6"), sym("lk"), 8n],
            sym("clen"),
            [sym("$x6"), sym("ck"), 8n]
          ],
          [
            sym("$x11"),
            [
              sym("or"),
              [sym("<"), sym("olen"), 0n],
              [sym(">"), sym("olen"), 8160n],
              [sym("<"), sym("llen"), 1n],
              [sym(">"), sym("llen"), 249n],
              [sym(">"), sym("clen"), 255n]
            ],
            [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
            [sym("ret"), [null]]
          ],
          [
            sym("$x8"),
            [
              sym("total"),
              [sym("and"), [sym("+"), sym("olen"), 24n], -8n],
              sym("hp0"),
              [sym("hp-get")],
              sym("nxt"),
              [sym("+"), sym("hp0"), sym("total")]
            ],
            [
              sym("$x16"),
              [
                sym("or"),
                [sym(">"), sym("olen"), 256n],
                [sym("=="), [sym("tc-load"), sym("sandbox")], 2n],
                [sym("!="), [sym("tc-load"), sym("arena-depth")], 0n],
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
                [sym("args"), sym("ptr"), [sym("alloca"), 64n]]
              ],
              [
                sym("$x3"),
                sym("op"),
                0n,
                [sym("or"), [sym("shl"), sym("total"), 8n], 16n],
                8n,
                sym("olen"),
                [sym("-"), sym("total"), 8n],
                0n
              ],
              [
                sym("$x3"),
                sym("args"),
                0n,
                [sym("+"), sym("sk"), 16n],
                8n,
                [sym("$x6"), sym("sk"), 8n],
                16n,
                [sym("+"), sym("lk"), 16n],
                24n,
                sym("llen"),
                32n,
                [sym("+"), sym("ck"), 16n],
                40n,
                sym("clen"),
                48n,
                [sym("+"), sym("hp0"), 16n],
                56n,
                sym("olen")
              ],
              [
                sym("$x11"),
                [sym("<"), [sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", sym("args")], 0n],
                [sym("call-void"), "rt_fatal_str", [sym("data"), "rt_d_hkdf_bad_arg"]],
                [sym("ret"), [null]]
              ],
              [sym("ret"), [sym("i64->val"), [sym("or"), sym("hp0"), 2n]]]
            ]
          ]
        ]
      ]
    ]
  ];
}

/**
 * Constant-time keyed HMAC-SHA384 midstate builtins (`bytes-hmac-sha384-init`, `bytes-hmac-sha384-mac`), parsed
 * from a compact source string for zero static .bss growth. Uses AVX-512VL / BMI2 / ARMv8.2 SHA-512 leaves + SW fallback.
 * Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
 */
// local
function xaAirRtW1dHmac384Routines0(): unknown {
  return [
    31078196345532968n,
    33600475964252261n,
    15025275005789233n,
    32487735572771377n,
    11303117550020191n,
    11666318468084851n,
    27619970328569888n,
    30511586957355884n,
    12701735112960800n,
    27347191335493694n,
    31364808069772404n,
    9052710647199079n,
    17206429805340968n,
    28746063345166368n,
    11593388733505644n,
    17214093201582112n,
    30518463015952445n,
    29400251390632480n,
    30507458488251745n,
    33321109838062447n,
    11294330311488888n,
    15315364513739888n,
    27619910137094196n,
    31642984422337388n,
    32132265940164649n,
    11294360224756837n,
    9074411871168105n,
    30511586794692904n,
    9052485929480736n,
    17237216130918696n,
    9126412000897056n,
    27417917472928290n,
    31362892174602549n,
    9701439369866083n,
    17501418159089696n,
    11668511855490665n,
    9128284775014944n,
    9052490224463979n,
    11585732068340264n,
    12785586698135584n,
    32125669863944054n,
    32474506253000564n,
    27689216896229736n,
    9045078373003116n,
    9125312501675123n,
    31369239078709614n,
    9605769224352885n,
    26850286406431858n,
    29400251104324968n,
    27411233778447201n,
    11294331423121252n,
    33258166199066665n,
    32757922264607841n,
    29114441382720116n,
    31364807818109301n,
    11661911921026418n,
    12785586698135584n,
    32125669863944054n,
    30506449962950516n,
    11294331389637471n,
    32125669814329700n,
    27423367785373556n,
    15819092153032547n,
    32474507056930612n,
    32132265939640948n,
    30515219325285477n,
    31369239078709545n,
    9605769224352885n,
    34166633993827442n,
    27423367786358132n,
    15819092153032547n,
    9698145380949812n,
    9140675751192608n,
    33249408412574070n,
    16176170359876705n,
    33258166958893088n,
    14696524431584353n,
    9052457361828640n,
    11294416198706216n,
    28268861235150113n,
    9052515998594848n,
    26868156335139122n,
    32213927062679927n,
    32777951110983263n,
    11578322932096882n,
    11294425974319136n,
    31639718939619432n,
    30434659903301421n,
    12785568557591913n,
    33898081618781543n,
    31639684763885684n,
    11585769662652464n,
    11294683358308384n,
    27432954505817896n,
    11659674120626284n,
    9119801085536553n,
    17237216131706664n,
    31362664612767776n,
    28268862493451361n,
    11595587761237858n,
    32695216228083744n,
    9117568898706787n,
    28197394158285409n,
    13546161100320869n,
    30997691473862697n,
    11593733386564728n,
    33898081971152928n,
    11586023942004852n,
    31075975797155872n,
    17214093201582112n,
    30449202658549821n,
    31069394530754927n,
    14109111321846372n,
    9069287908581417n,
    33816751962614568n,
    30248802588303414n,
    11585795079615008n,
    12785586698135584n,
    32125669863944054n,
    32474506253000564n,
    29117685289934690n,
    14109118564409957n,
    11294674819164192n,
    9135169506927987n,
    13827666186616360n,
    9060435913947186n,
    11585731040389424n,
    32762642567276841n,
    11294683626938401n,
    32125669998354787n,
    27408017925562228n,
    13827605928045676n,
    11294360224741426n,
    11294657622274672n,
    9135178327617640n,
    10177217761146990n,
    14696524061619064n,
    29309073529781805n,
    14390614882332784n,
    9068910287665464n,
    14694084387549745n,
    28555588823232544n,
    9135246979113332n,
    33282411122288936n,
    9133020994890849n,
    11585769310285928n,
    28547892241836329n,
    27992639003437684n,
    11294675020292210n,
    9114278953774177n,
    11294360225592626n,
    9133043677689449n,
    31593561262025000n,
    30506457592001140n,
    11294407691681325n,
    32125669814329700n,
    27417917471874932n,
    9700344149063731n,
    29317516172536105n,
    9133043677687907n,
    31593561262025000n,
    30506457592001140n,
    11294407691681325n,
    32125669814329700n,
    27423367785373556n,
    32778015450816355n,
    9052456015700595n,
    30240006584411176n,
    27432987451533344n,
    9064607553301868n,
    11595587761300843n,
    9054650597665568n,
    9052511983922031n,
    10177218917788779n,
    15798244493768312n,
    12710493725597737n,
    17501392070912032n,
    32780217440548457n,
    31640784242614313n,
    27425583061295967n,
    29308806201155684n,
    31279083688063075n,
    31362642012757872n,
    9064607551349857n,
    11600058670670696n,
    11294360341604896n,
    32774381926380911n,
    12723782249095282n,
    12147543822856254n,
    11600058670608160n,
    28548991753464105n,
    27992605923308397n,
    31091381873680498n,
    11593388988637283n,
    11294360476987680n,
    30153273841313385n,
    15817785274688876n,
    30518463015952425n,
    9605764845893165n,
    26850286406431858n,
    26795309717874803n,
    31642983152968050n,
    11294657588521760n,
    15315364513739888n,
    9052770526240820n,
    28826068683667508n,
    28548180006021152n,
    30724891056545902n,
    32405328270421349n,
    14696524061635171n,
    30153498459913773n,
    31073763766315376n,
    29404411799873833n,
    9073342294617193n,
    9052520591728746n,
    30161941376279592n,
    28254628854898807n,
    27992604846483744n,
    11294360228995186n,
    29590492638311539n,
    32216172403373110n,
    13827949525671979n,
    11294639246620722n,
    9138501244317560n,
    9052456992338031n,
    9118741425320744n,
    32197493457696361n,
    32210709204986400n,
    26863719606086432n,
    10177217756211555n,
    15798238874645112n,
    30792291960498473n,
    32780217445085283n,
    14696211842408560n,
    27986305084825641n,
    32216172403390832n,
    9130844743475243n,
    9137393137955894n,
    27412096730346550n,
    28263425116040300n,
    13923525718057504n,
    13850966339313508n,
    30227152718946098n,
    31653245115966067n,
    17501418159089696n,
    32197493457696361n,
    27910141289504809n,
    29677425913523297n,
    33600475964252260n,
    15025275005789233n,
    27988533991911985n,
    32774414938567531n,
    31653245115968370n,
    12147542593910304n,
    17501418159089696n,
    32197493457696361n,
    9052520591728681n,
    30506375987603761n,
    9117603259100524n,
    28201886443401762n,
    34444831894102367n,
    28839512992871013n,
    14109424502382626n,
    28554489311606325n,
    11586054208299124n,
    32132265939642665n,
    9118724144788847n,
    28201886443401762n,
    32474502762686559n,
    30785450347290984n,
    9701409622549345n,
    9068188396955680n,
    9130813252727923n,
    33054757356924013n,
    11586010939875188n,
    30443417207141920n,
    28754600427943013n,
    11294407691673648n,
    15315236586352492n,
    12723782249095220n,
    33258167076155454n,
    14696524431584353n,
    9114351732795424n,
    32474507024560674n,
    29378066756493672n,
    32483290449862519n,
    11593388732786978n,
    29590522497081385n,
    13924370546177078n,
    13623087319097394n,
    9126412000897056n,
    28201886443401762n,
    14127854172795743n,
    27422259685058655n,
    9052456015262567n,
    32774381958820648n,
    31362935157170290n,
    11593466209395043n,
    30236992501981225n,
    31569317215891488n,
    32197493457121908n,
    11294360225461792n,
    32774381959934067n,
    12723782249095282n,
    32777680494817342n,
    33816751962138992n,
    33258167041990706n,
    14696524431584353n,
    9114351732795424n,
    32474507024560674n,
    30222491686625640n,
    32492149688314146n,
    28552570920251424n,
    11595695263870559n,
    30522912702734377n,
    15249359641258016n,
    11294623291416628n,
    9073342294552161n,
    13846289219677293n,
    9074411871152434n,
    30511586794692904n,
    11585760719877152n,
    11294683358308384n,
    31560873343479080n,
    14696524061635188n,
    30716448413335085n,
    31647415520536944n,
    29598992378916896n,
    32216172773323830n,
    32780217439954976n,
    15253664035925855n,
    29598991149246761n,
    30716219852595302n,
    11597881122121068n,
    31075975797155872n,
    32210693289027616n,
    9116486679928933n,
    9052511983908969n,
    9060115054092909n,
    9117568898725416n,
    15878186523260456n,
    31645182289391904n,
    9052456132571764n,
    28554795668436520n,
    29590483830712352n,
    30716133836398648n,
    9066783879949410n,
    9117568898725416n,
    15878186523260456n,
    31645182289391904n,
    11585786774319732n,
    32210693289027616n,
    9116486679928933n,
    9052511983908969n,
    14129963169768045n,
    28254628860012576n,
    29590483830712352n,
    30716133836398648n,
    11595669214229616n,
    31371761667285033n,
    27977580848113010n,
    11600058667002144n,
    14672344540933408n,
    27425584370425912n,
    9116486679928932n,
    9052511983908969n,
    15819912659628141n,
    14487320499595561n,
    15235294494354720n,
    15516549451423796n,
    9060216871067698n,
    9060114195030064n,
    13564813198243385n,
    14127835898716212n,
    9060191385432096n,
    15323212660564520n,
    11600067608780852n,
    31369548449982761n,
    9119801085554279n,
    31073763799875112n,
    28548991753465888n,
    27704533961433965n,
    32216173561015148n,
    11586028169882912n,
    28555886338058272n,
    12229268422008948n,
    30716418213440800n,
    32695215897601388n,
    15878186523850098n,
    9056849616252960n,
    28548188595171633n,
    33816751962138990n,
    9125312506699828n,
    14127764196387949n,
    31371760358140216n,
    9064607551350130n,
    13846289169801837n,
    32413740916809778n,
    15315236604243828n,
    9125312506699828n,
    32477546799968817n,
    11294407692149111n,
    9054650597402739n,
    14127764196387949n,
    11585730973280568n,
    30506375987603753n,
    32474576057409644n,
    27689216896229736n,
    27408022068490092n,
    9044798224038006n,
    32774414943679603n,
    9064607553301874n,
    12701736219992685n,
    11294361420242993n,
    9130821838665764n,
    28254628854898736n,
    27704532800006432n,
    15797959968975724n,
    9117568898705440n,
    30507518316000873n,
    15253662942634091n,
    9117568898705440n,
    30507518316000873n,
    14109110210469995n,
    28254628854898740n,
    27704532800006432n,
    9052503410764652n,
    27425583061283379n,
    30716181084708964n,
    11595669213768802n,
    31362642009404448n,
    9064607551349857n,
    13568112727974509n,
    30506375987603753n,
    9117603259100524n,
    28201886443401762n,
    34444831894102367n,
    28839512992871013n,
    9125312506699810n,
    32132265940628017n,
    14696524061635685n,
    11294648932122157n,
    26868170511905391n,
    11585769314083439n,
    31569315986221353n,
    28548142445392495n,
    31075975797155872n,
    28548991753464105n,
    27992606007911277n,
    9133043683106930n
  ];
}

/** Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`). */
// local
function xaAirRtW1dHmac384Routines1(): unknown {
  return [
    28826068683666486n,
    30519282718615584n,
    11602262268866149n,
    11294430269286432n,
    32202991148753518n,
    15516782239182112n,
    30506375987603753n,
    9117603259100524n,
    28201886443401762n,
    14127854172795743n,
    28815396952629855n,
    9132970713555564n,
    28746054750990445n,
    11294361420243052n,
    31367005717423475n,
    9126395119149171n,
    11585731040404078n,
    11949927976935465n,
    9127481729099808n,
    9056849616975465n,
    31367007008287853n,
    31645216497281395n,
    9133043677688436n,
    31593561262025000n,
    30716142190359156n,
    11586049812734064n,
    9062690838814761n,
    9054650597928820n,
    14127764196387949n,
    27689454040787256n,
    31632363056408608n,
    32202991148741686n,
    13851786879136800n,
    27689479877699881n,
    31632363056408608n,
    30514141288477750n,
    11596688530568224n,
    29598992110067753n,
    28554455421558886n,
    9052494805147757n,
    31351612684509233n,
    16932618224871456n,
    13846289202901536n,
    9062386113718578n,
    9052456016163890n,
    17237216130918696n,
    9052494523166240n,
    33530850287383336n,
    14390882231218281n,
    30724891056091186n,
    30716456751820133n,
    32215863036439650n,
    9069223420849781n,
    30514141288474928n,
    11585790788398624n,
    17495568178292768n,
    11593389877588512n,
    31634518895831072n,
    9125312506699897n,
    28554456332529773n,
    33816751962138989n,
    9125312506699828n,
    15817785274623346n,
    32210693283913769n,
    30716181084708965n,
    9129666496130146n,
    11294361184594280n,
    29590492638311539n,
    30236992501462070n,
    9129666491918368n,
    27689479877699896n,
    30518463015952425n,
    9605764845893165n,
    26850286406431858n,
    26795309717874803n,
    30511857629097058n,
    11294674735276066n,
    15315364513739888n,
    11658587297095732n,
    9126385140526624n,
    30724891056107627n,
    30716456751820133n,
    32215863036439650n,
    9069223420849781n,
    11602262268848432n,
    11294430269286432n,
    33539640823652457n,
    16932618208307560n,
    9052520624187680n,
    9118741425320744n,
    30507518316000873n,
    32477546803699819n,
    11294407692149111n,
    15315236586352492n,
    29590548221468724n,
    33816751962138921n,
    11602185898963762n,
    14768795476306217n,
    14672344540933408n,
    9052520591728696n,
    9118741425320744n,
    30507518316000873n,
    11294390441025643n,
    14696555088409442n,
    11585795348771104n,
    31634518895831072n,
    11294674735276153n,
    31651779396662384n,
    9052503477875316n,
    27412096730346550n,
    28263425116040300n,
    13923525718057504n,
    13850966339313508n,
    26867028004593458n,
    32197493456530534n,
    17501418159089696n,
    30507518316000873n,
    30511585933928811n,
    10177217760881440n,
    13546434898966904n,
    30515194881384489n,
    9122786423873637n,
    32777713473894452n,
    14696523931939439n,
    17501150830471200n,
    9054650597799024n,
    29944578013689199n,
    29590233711784224n,
    31632363056408608n,
    27425583061283894n,
    32405030944972900n,
    11585731879268963n,
    9063491111757856n,
    9052456016683113n,
    33263990949897000n,
    32776588196342127n,
    28536034978527071n,
    31369502585218145n,
    32404954441671263n,
    28552570920268387n,
    28554489311620703n,
    12723782249095284n,
    31287842137273918n,
    31348676205944946n,
    11585730956520034n,
    33055108365297961n,
    32125669881047412n,
    32784560712474484n,
    27973145224770405n,
    14698492117676895n,
    11294331136732511n,
    13903824384455464n,
    11659639894587442n,
    33249675942111264n,
    27432953242545249n,
    9070387420209260n,
    27432987456141096n,
    9064607553301868n,
    14128060649534579n,
    11294653590546744n,
    15315364513341814n,
    11585998340038708n,
    9066785351673888n,
    17206429806128936n,
    33531137949247520n,
    11595587756957811n,
    27347191670581280n,
    15516778241221742n,
    9605510365061161n,
    26850286406431858n,
    32773617136857701n,
    27433225055138655n,
    33816751962137196n,
    9074411871155761n,
    12710492769887272n,
    9052494524282656n,
    11602262268848440n,
    13923525718057504n,
    26849392886046564n,
    26797538772346995n,
    9698188078637410n,
    9069287908581417n,
    29317516294645800n,
    9052779148946800n,
    30513819036772716n,
    30997609856722733n,
    29308767306806392n,
    11585769695096944n,
    11294683358308384n,
    27432954505817896n,
    11659674120626284n,
    9119801085536553n,
    17237216131706664n,
    31362664612767776n,
    28268862493451361n,
    11595587761237858n,
    32695216228083744n,
    9117568898706787n,
    28197394158285409n,
    13546161100320869n,
    30997691473862697n,
    11593733386564728n,
    33898081971152928n,
    11586023942004852n,
    31075975797155872n,
    17214093201582112n,
    30449202658549821n,
    31069394530754927n,
    14109111321846372n,
    30518463015952425n,
    9605764845893165n,
    26850286406431858n,
    32195248316703347n,
    9054650592552295n,
    9132992188915762n,
    12710492769887272n,
    9052494523889440n,
    11585731040389432n,
    9416653303980073n,
    27910142552272672n,
    32776588196867169n,
    30506360054772575n,
    15819911316336492n,
    32211464985585961n,
    31639718943680367n,
    33898082876093229n,
    14487320499595636n,
    17501150830471200n,
    13634391405393008n,
    14698482433531945n,
    15819911681030196n,
    9052485930202656n,
    31279050473698088n,
    14696524061635701n,
    11294648932122157n,
    9060458596168303n,
    9052456015702322n,
    31287841266345000n,
    33258165913526387n,
    14696524431584353n,
    13903824384455456n,
    9052494519416882n,
    11294377387257199n,
    15315364513341814n,
    9052723549642804n,
    11294662046263602n,
    12785539801948205n,
    33054756380764478n,
    9052456166107508n,
    27412390016545832n,
    26868156335156332n,
    27423367785361783n,
    15819092153032547n,
    32193027785973556n,
    9054650592556897n,
    9052511983924079n,
    13827928246725416n,
    15331745429727542n,
    9052520293691168n,
    11585730806116207n,
    41n
  ];
}

/** Unpack and parse `xa-air-rt-w1d-hmac384-routines` from `.text` 56-bit word chunks (zero `.data`/`.bss`). */
// local
function xaAirRtW1dHmac384Routines(): unknown {
  return xaAirRtW1dParse7(xaAppendFast(xaAirRtW1dHmac384Routines0(), xaAirRtW1dHmac384Routines1()));
}

/** Unexpanded compact keyed HMAC-SHA256, HMAC-SHA384, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list. */
// local
function xaAirRtW1dHmacRaw(): unknown {
  return xaAirRtW1dConcat(
    [
      xaAirRtW1dHmacInitRawRoutine(),
      xaAirRtW1dHmacInitBuiltin(),
      xaAirRtW1dHmacMacRawRoutine(),
      xaAirRtW1dHmacMacBuiltin(),
      xaAirRtW1dHmac384Routines(),
      xaAirRtW1dSha256MidstateRoutines(),
      xaAirRtW1dSha256FromMidRawRoutine(),
      xaAirRtW1dSha256FromMidBuiltin(),
      xaAirRtW1dSha256SliceBuiltin(),
      xaAirRtW1dSslotQuicCache(),
      xaAirRtW1dSslotQuicOps(),
      xaAirRtW1dSslotQuicSealExec(),
      xaAirRtW1dSslotQuicSealInto(),
      xaAirRtW1dSslotQuicOpenExec(),
      xaAirRtW1dSslotQuicOpenInto(),
      xaAirRtW1dSslotEcbRoutines(),
      xaAirRtW1dSslotEcbIntoRoutines(),
      xaAirRtW1dHkdfBuiltins()
    ]
  );
}

/** Complete keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (eagerly expanded). */
export function xaAirRtW1dHmacRoutines(): unknown {
  return xaAirRtW1nExpandList(xaAirRtW1dHmacRaw(), null, xaAirRtW1nStmpl(), null);
}

/** Lazy keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (expanded on demand). */
export function xaAirRtW1dHmacRoutinesLazy(): unknown {
  return xaAirRtW1nLazyList(xaAirRtW1dHmacRaw(), sym("w2p"), null, null);
}

