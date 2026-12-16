% [Alien pure view (erlang) | 24 fns, 0 structs | 0 effectful]
-module(alien_mod).
-export([xa_air_rt_w1d_hmac_data/0, xa_air_rt_w1d_hmac_routines/0, xa_air_rt_w1d_hmac_routines_lazy/0]).

%% Static error strings for invalid midstate/block arguments passed to HMAC-SHA256 and SHA-256 midstate builtins.
xa_air_rt_w1d_hmac_data() ->
    [
        [data, "rt_d_hmac_sha256_bad_st", "string", "bytes-hmac-sha256-mac: state must be 64 bytes\n"],
        [data, "rt_d_hmac_sha384_bad_st", "string", "bytes-hmac-sha384-mac: state must be 128 bytes\n"],
        [
            data,
            "rt_d_sha256_mid_bad_blk",
            "string",
            "bytes-sha256-midstate: input length must be a positive multiple of 64\n"
        ],
        [
            data,
            "rt_d_sha256_mid_bad_arg",
            "string",
            "bytes-sha256-from-midstate: invalid state, prefix, or output length\n"
        ],
        [
            data,
            "rt_d_sha256_slice_bad_arg",
            "string",
            "bytes-sha256-slice: invalid offset, length, or total size\n"
        ],
        [data, "rt_d_cc_bad_key", "string", "bytes-chacha20: key must be 32 bytes\n"],
        [data, "rt_d_cc_bad_nonce", "string", "bytes-chacha20: nonce must be 12 bytes\n"],
        [data, "rt_d_cc_bad_ctr", "string", "bytes-chacha20: counter out of u32 range\n"],
        [data, "rt_d_cc_ctr_ovf", "string", "bytes-chacha20: counter overflow\n"],
        [
            data,
            "rt_d_hkdf_bad_arg",
            "string",
            "bytes-hkdf-sha256: invalid label, context, or output length\n"
        ]
    ].

%% Precompute 64-byte opaque HMAC-SHA256 midstate `ipad_st[32] || opad_st[32]` into `out_obj + 16`, wiping scratch.
% local
xa_air_rt_w1d_hmac_init_raw_routine() ->
    [
        [
            routine,
            "rt_w1d_hmac_sha256_init_raw",
            [['$x7', kp, klen, out_obj]],
            val,
            ['call-void', "rt_w1d_hmac_sha256_midstate_raw", kp, klen, ['i64->ptr', ['+', out_obj, 16]]],
            ['if', ['==', [call, "rt_w1d_sha256_hw_flag"], 0], ['call-void', "rt_w1d_aes_scrub_stack"]],
            [ret, ['i64->val', ['or', out_obj, 2]]]
        ]
    ].

%% Frameless tailcall entrypoint `bytes-hmac-sha256-init(key) -> str(64)` plus GC-safe slow/sandbox helper.
% local
xa_air_rt_w1d_hmac_init_builtin() ->
    [
        [
            routine,
            "rt_w1d_hmac_sha256_init_slow",
            [[key, val]],
            val,
            [
                'if',
                ['==', ['tc-load', sandbox], 2],
                [
                    '$x8',
                    [klen0, ['$x6', ['-', ['val->i64', key], 2], 8], kcost, [select, ['>', klen0, 64], klen0, 0]],
                    ['call-void', "rt_w1d_sb_charge", ['+', 2, [shr, kcost, 6]]]
                ]
            ],
            [
                'let*',
                [
                    [out, val, [call, "rt_str_alloc", 64]],
                    ['$x2', ok, ['-', ['val->i64', key], 2], klen, ['$x6', ok, 8], oo, ['-', ['val->i64', out], 2]]
                ],
                [tailcall, "rt_w1d_hmac_sha256_init_raw", ['+', ok, 16], klen, oo]
            ]
        ],
        [
            routine,
            "rt_b_bytes_hmac_sha256_init",
            [[key, val]],
            val,
            [
                '$x9',
                [wk, ['val->i64', key]],
                ['$x16', ['!=', ['and', wk, 7], 2], "rt_w1d_err_not_str_val"],
                [
                    '$x8',
                    [hp0, ['hp-get'], lim, ['hl-get'], nxt, ['+', hp0, 88]],
                    [
                        '$x16',
                        [
                            'or',
                            ['==', ['tc-load', sandbox], 2],
                            ['!=', ['tc-load', 'arena-depth'], 0],
                            ['u<', nxt, hp0],
                            ['u>', nxt, lim]
                        ],
                        "rt_w1d_hmac_sha256_init_slow",
                        key
                    ],
                    ['hp-set', nxt],
                    [
                        'let*',
                        [[op, ptr, ['i64->ptr', hp0]], ['$x2', ok, ['-', wk, 2], klen, ['$x6', ok, 8]]],
                        ['$x3', op, 0, 22544, 8, 64, 80, 0],
                        [tailcall, "rt_w1d_hmac_sha256_init_raw", ['+', ok, 16], klen, hp0]
                    ]
                ]
            ]
        ]
    ].

%% Compute 32-byte HMAC-SHA256 tag from precomputed 64-byte midstate `stp` into `out_obj + 16`, wiping scratch.
% local
xa_air_rt_w1d_hmac_mac_raw_routine() ->
    [
        [
            routine,
            "rt_w1d_hmac_sha256_mac_raw",
            [['$x7', stp, mp, mlen, out_obj]],
            val,
            [
                'let*',
                [
                    [scratch, ptr, [alloca, 160]],
                    [mblk, ptr, ['ptr+', scratch, 32]],
                    [sptr, ptr, ['i64->ptr', stp]],
                    ['$x2', shani, [call, "rt_w1d_sha256_hw_flag"], pos, 0]
                ],
                [vstore, [vec, i8, 16], scratch, 0, [vload, [vec, i8, 16], sptr, 0]],
                [vstore, [vec, i8, 16], scratch, 16, [vload, [vec, i8, 16], sptr, 16]],
                [
                    'if',
                    ['>=', mlen, 64],
                    [
                        '$x9',
                        [nblks, [shr, mlen, 6]],
                        [
                            '$x12',
                            shani,
                            ['call-void', "rt_sha256_blocks_shani", scratch, mp, nblks],
                            ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, mp, nblks]
                        ],
                        ['set!', pos, [shl, nblks, 6]]
                    ]
                ],
                [
                    'let',
                    [['rem', i64, ['-', mlen, pos]], [mptr, ptr, ['i64->ptr', ['+', mp, pos]]]],
                    [
                        'if',
                        ['>=', 'rem', 56],
                        [
                            progn,
                            [
                                '$x3',
                                mblk,
                                0,
                                [load, i64, mptr, 0],
                                8,
                                [load, i64, mptr, 8],
                                16,
                                [load, i64, mptr, 16],
                                24,
                                [load, i64, mptr, 24],
                                32,
                                [load, i64, mptr, 32],
                                40,
                                [load, i64, mptr, 40],
                                48,
                                [load, i64, mptr, 48],
                                56,
                                0
                            ],
                            [
                                '$x9',
                                [i, 56],
                                [while, ['<', i, 'rem'], [store, i8, mblk, i, [load, i8, mptr, i]], ['$x23', i, 1]]
                            ],
                            ['$x4', mblk, 'rem', 128],
                            [
                                '$x3',
                                mblk,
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
                                [bswap64, [shl, ['+', 64, mlen], 3]]
                            ],
                            [
                                '$x12',
                                shani,
                                ['call-void', "rt_sha256_blocks_shani", scratch, ['+', ['ptr->i64', scratch], 32], 2],
                                ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', ['ptr->i64', scratch], 32], 2]
                            ]
                        ],
                        [
                            '$x9',
                            [i, 0],
                            [while, ['<=', ['+', i, 8], 'rem'], [store, i64, mblk, i, [load, i64, mptr, i]], ['$x23', i, 8]],
                            ['$x9', [z, i], [while, ['<', z, 56], [store, i64, mblk, z, 0], ['$x23', z, 8]]],
                            [while, ['<', i, 'rem'], [store, i8, mblk, i, [load, i8, mptr, i]], ['$x23', i, 1]],
                            ['$x4', mblk, 'rem', 128],
                            [store, i64, mblk, 56, [bswap64, [shl, ['+', 64, mlen], 3]]],
                            [
                                '$x12',
                                shani,
                                ['call-void', "rt_sha256_blocks_shani", scratch, ['+', ['ptr->i64', scratch], 32], 1],
                                ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', ['ptr->i64', scratch], 32], 1]
                            ]
                        ]
                    ]
                ],
                [store, i32, scratch, 32, [bswap32, [load, i32, scratch, 0]]],
                [store, i32, scratch, 36, [bswap32, [load, i32, scratch, 4]]],
                [store, i32, scratch, 40, [bswap32, [load, i32, scratch, 8]]],
                [store, i32, scratch, 44, [bswap32, [load, i32, scratch, 12]]],
                [store, i32, scratch, 48, [bswap32, [load, i32, scratch, 16]]],
                [store, i32, scratch, 52, [bswap32, [load, i32, scratch, 20]]],
                [store, i32, scratch, 56, [bswap32, [load, i32, scratch, 24]]],
                [store, i32, scratch, 60, [bswap32, [load, i32, scratch, 28]]],
                [
                    'let',
                    [[hcp, ptr, ['i64->ptr', ['val->i64', [data, "rt_d_hmac_consts"]]]]],
                    [vstore, [vec, i8, 16], scratch, 64, [vload, [vec, i8, 16], hcp, 32]],
                    [vstore, [vec, i8, 16], scratch, 80, [vload, [vec, i8, 16], hcp, 48]]
                ],
                [vstore, [vec, i8, 16], scratch, 0, [vload, [vec, i8, 16], sptr, 32]],
                [vstore, [vec, i8, 16], scratch, 16, [vload, [vec, i8, 16], sptr, 48]],
                [
                    '$x12',
                    shani,
                    ['call-void', "rt_sha256_blocks_shani", scratch, ['+', ['ptr->i64', scratch], 32], 1],
                    ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', ['ptr->i64', scratch], 32], 1]
                ],
                [
                    'let',
                    [[op, ptr, ['i64->ptr', ['+', out_obj, 16]]]],
                    [store, i32, op, 0, [bswap32, [load, i32, scratch, 0]]],
                    [store, i32, op, 4, [bswap32, [load, i32, scratch, 4]]],
                    [store, i32, op, 8, [bswap32, [load, i32, scratch, 8]]],
                    [store, i32, op, 12, [bswap32, [load, i32, scratch, 12]]],
                    [store, i32, op, 16, [bswap32, [load, i32, scratch, 16]]],
                    [store, i32, op, 20, [bswap32, [load, i32, scratch, 20]]],
                    [store, i32, op, 24, [bswap32, [load, i32, scratch, 24]]],
                    [store, i32, op, 28, [bswap32, [load, i32, scratch, 28]]]
                ],
                [
                    '$x9',
                    [base, ['ptr->i64', scratch], wi, 0],
                    [while, ['<', wi, 160], ['store-rel', i64, ['i64->ptr', ['+', base, wi]], 0, 0], ['$x23', wi, 8]]
                ],
                [fence],
                [ret, ['i64->val', ['or', out_obj, 2]]]
            ]
        ]
    ].

%% Frameless tailcall entrypoint `bytes-hmac-sha256-mac(state64, msg) -> str(32)` plus error and GC-safe slow helpers.
% local
xa_air_rt_w1d_hmac_mac_builtin() ->
    [
        [
            routine,
            "rt_w1d_hmac_sha256_bad_st",
            nil,
            '->',
            [val],
            [attrs, noguard, noreturn],
            ['call-void', "rt_fatal_str", [data, "rt_d_hmac_sha256_bad_st"]],
            [ret, [nil]]
        ],
        [
            routine,
            "rt_w1d_hmac_sha256_mac_slow",
            [[state64, val], [msg, val]],
            val,
            [
                'if',
                ['==', ['tc-load', sandbox], 2],
                ['call-void', "rt_w1d_sb_charge", ['+', 2, [shr, ['$x6', ['-', ['val->i64', msg], 2], 8], 6]]]
            ],
            [
                'let*',
                [
                    [out, val, [call, "rt_str_alloc", 32]],
                    [
                        '$x2',
                        os,
                        ['-', ['val->i64', state64], 2],
                        om,
                        ['-', ['val->i64', msg], 2],
                        mlen,
                        ['$x6', om, 8],
                        oo,
                        ['-', ['val->i64', out], 2]
                    ]
                ],
                [tailcall, "rt_w1d_hmac_sha256_mac_raw", ['+', os, 16], ['+', om, 16], mlen, oo]
            ]
        ],
        [
            routine,
            "rt_b_bytes_hmac_sha256_mac",
            [[state64, val], [msg, val]],
            val,
            [
                '$x9',
                [ws, ['val->i64', state64], wm, ['val->i64', msg]],
                ['$x16', ['or', ['!=', ['and', ws, 7], 2], ['!=', ['and', wm, 7], 2]], "rt_w1d_err_not_str_val"],
                [
                    '$x9',
                    [os0, ['-', ws, 2], om0, ['-', wm, 2]],
                    ['$x16', ['!=', ['$x6', os0, 8], 64], "rt_w1d_hmac_sha256_bad_st"],
                    [
                        '$x8',
                        [hp0, ['hp-get'], lim, ['hl-get'], nxt, ['+', hp0, 56]],
                        [
                            '$x16',
                            [
                                'or',
                                ['==', ['tc-load', sandbox], 2],
                                ['!=', ['tc-load', 'arena-depth'], 0],
                                ['u<', nxt, hp0],
                                ['u>', nxt, lim]
                            ],
                            "rt_w1d_hmac_sha256_mac_slow",
                            state64,
                            msg
                        ],
                        ['hp-set', nxt],
                        [
                            'let',
                            [[op, ptr, ['i64->ptr', hp0]], [mlen0, i64, ['$x6', om0, 8]]],
                            ['$x3', op, 0, 14352, 8, 32, 48, 0],
                            [tailcall, "rt_w1d_hmac_sha256_mac_raw", ['+', os0, 16], ['+', om0, 16], mlen0, hp0]
                        ]
                    ]
                ]
            ]
        ]
    ].

%% Compress `nblks` 64-byte blocks starting from SHA-256 IV into raw 32-byte midstate `out_obj + 16`.
% local
xa_air_rt_w1d_sha256_midstate_routines() ->
    [
        [
            routine,
            "rt_w1d_sha256_mid_bad_blk",
            nil,
            '->',
            [val],
            [attrs, noguard, noreturn],
            ['call-void', "rt_fatal_str", [data, "rt_d_sha256_mid_bad_blk"]],
            [ret, [nil]]
        ],
        [
            routine,
            "rt_w1d_sha256_midstate_raw",
            [['$x7', bp, nblks, out_obj]],
            val,
            [
                'let*',
                [
                    [h0p, ptr, ['i64->ptr', ['val->i64', [data, "rt_d_sha_h0"]]]],
                    [op, ptr, ['i64->ptr', ['+', out_obj, 16]]],
                    [shani, i64, [call, "rt_w1d_sha256_hw_flag"]]
                ],
                [vstore, [vec, i8, 16], op, 0, [vload, [vec, i8, 16], h0p, 0]],
                [vstore, [vec, i8, 16], op, 16, [vload, [vec, i8, 16], h0p, 16]],
                [
                    '$x12',
                    shani,
                    ['call-void', "rt_sha256_blocks_shani", op, bp, nblks],
                    ['call-void', "rt_w1d_sha256_blocks_scalar", op, bp, nblks]
                ],
                [ret, ['i64->val', ['or', out_obj, 2]]]
            ]
        ],
        [
            routine,
            "rt_w1d_sha256_midstate_slow",
            [[blk, val]],
            val,
            [
                'if',
                ['==', ['tc-load', sandbox], 2],
                ['call-void', "rt_w1d_sb_charge", [shr, ['$x6', ['-', ['val->i64', blk], 2], 8], 6]]
            ],
            [
                'let*',
                [
                    [out, val, [call, "rt_str_alloc", 32]],
                    [
                        '$x2',
                        ob,
                        ['-', ['val->i64', blk], 2],
                        nblks,
                        [shr, ['$x6', ob, 8], 6],
                        oo,
                        ['-', ['val->i64', out], 2]
                    ]
                ],
                [tailcall, "rt_w1d_sha256_midstate_raw", ['+', ob, 16], nblks, oo]
            ]
        ],
        [
            routine,
            "rt_b_bytes_sha256_midstate",
            [[blk, val]],
            val,
            [
                '$x9',
                [wb, ['val->i64', blk]],
                ['$x16', ['!=', ['and', wb, 7], 2], "rt_w1d_err_not_str_val"],
                [
                    '$x8',
                    [ob, ['-', wb, 2], blen, ['$x6', ob, 8]],
                    ['$x16', ['or', ['<=', blen, 0], ['!=', ['and', blen, 63], 0]], "rt_w1d_sha256_mid_bad_blk"],
                    [
                        '$x8',
                        [hp0, ['hp-get'], lim, ['hl-get'], nxt, ['+', hp0, 56]],
                        [
                            '$x16',
                            [
                                'or',
                                ['==', ['tc-load', sandbox], 2],
                                ['!=', ['tc-load', 'arena-depth'], 0],
                                ['u<', nxt, hp0],
                                ['u>', nxt, lim]
                            ],
                            "rt_w1d_sha256_midstate_slow",
                            blk
                        ],
                        ['hp-set', nxt],
                        [
                            'let',
                            [[op, ptr, ['i64->ptr', hp0]]],
                            ['$x3', op, 0, 14352, 8, 32, 48, 0],
                            [tailcall, "rt_w1d_sha256_midstate_raw", ['+', ob, 16], [shr, blen, 6], hp0]
                        ]
                    ]
                ]
            ]
        ]
    ].

%% Finalize SHA-256 from precomputed 32-byte midstate over `hdr || span[mp_i64..mp_i64+mlen)` with total byte length
%% `pfx + len(hdr) + mlen`, writing `out_len` (`1..32`) bytes into `out_obj + 16` and scrubbing stack scratch.
% local
xa_air_rt_w1d_sha256_from_mid_raw_routine() ->
    [[
        routine,
        "rt_w1d_sha256_from_mid_raw",
        [['$x7', st_p, hdr_obj, mp_i64, mlen, pfx, out_obj]],
        val,
        [
            'let*',
            [
                [scratch, ptr, [alloca, 160]],
                [mblk, ptr, ['ptr+', scratch, 32]],
                [sptr, ptr, ['i64->ptr', st_p]],
                [hp, ptr, ['i64->ptr', ['+', hdr_obj, 16]]],
                [hlen, i64, ['$x6', hdr_obj, 8]],
                [mp, ptr, ['i64->ptr', mp_i64]],
                [
                    '$x2',
                    olen,
                    ['$x6', out_obj, 8],
                    tot_tail,
                    ['+', hlen, mlen],
                    tot_bits_be,
                    [bswap64, [shl, ['+', pfx, tot_tail], 3]],
                    shani,
                    [call, "rt_w1d_sha256_hw_flag"],
                    wipe_n,
                    96
                ]
            ],
            [
                '$x3',
                scratch,
                0,
                [load, i64, sptr, 0],
                8,
                [load, i64, sptr, 8],
                16,
                [load, i64, sptr, 16],
                24,
                [load, i64, sptr, 24]
            ],
            [
                'if',
                ['<', tot_tail, 56],
                [
                    progn,
                    ['$x3', mblk, 0, 0, 8, 0, 16, 0, 24, 0, 32, 0, 40, 0, 48, 0],
                    [
                        '$x9',
                        [i, 0],
                        [while, ['<=', ['+', i, 8], hlen], [store, i64, mblk, i, [load, i64, hp, i]], ['$x23', i, 8]],
                        [while, ['<', i, hlen], [store, i8, mblk, i, [load, i8, hp, i]], ['$x23', i, 1]]
                    ],
                    [
                        'let',
                        [[j, i64, 0], [dst, ptr, ['ptr+', mblk, hlen]]],
                        [while, ['<=', ['+', j, 8], mlen], [store, i64, dst, j, [load, i64, mp, j]], ['$x23', j, 8]],
                        [while, ['<', j, mlen], [store, i8, dst, j, [load, i8, mp, j]], ['$x23', j, 1]]
                    ],
                    ['$x4', mblk, tot_tail, 128],
                    [store, i64, mblk, 56, tot_bits_be],
                    [
                        '$x12',
                        shani,
                        ['call-void', "rt_sha256_blocks_shani", scratch, ['+', ['ptr->i64', scratch], 32], 1],
                        ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', ['ptr->i64', scratch], 32], 1]
                    ]
                ],
                [
                    '$x9',
                    [fill, 0, hpos, 0, mpos, 0],
                    ['set!', wipe_n, 160],
                    [
                        'if',
                        ['>=', hlen, 64],
                        [
                            '$x9',
                            [nb, [shr, hlen, 6]],
                            [
                                '$x12',
                                shani,
                                ['call-void', "rt_sha256_blocks_shani", scratch, ['+', hdr_obj, 16], nb],
                                ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', hdr_obj, 16], nb]
                            ],
                            ['set!', hpos, [shl, nb, 6]]
                        ]
                    ],
                    [
                        'let',
                        [[hrem, i64, ['-', hlen, hpos]], [hsrc, ptr, ['ptr+', hp, hpos]], [hi, i64, 0]],
                        [while, ['<', hi, hrem], [store, i8, mblk, hi, [load, i8, hsrc, hi]], ['$x23', hi, 1]],
                        ['set!', fill, hrem]
                    ],
                    [
                        'if',
                        ['>', fill, 0],
                        [
                            '$x9',
                            [need, ['-', 64, fill]],
                            [
                                'if',
                                ['>=', mlen, need],
                                [
                                    'let',
                                    [[k, i64, 0], [dst, ptr, ['ptr+', mblk, fill]]],
                                    [while, ['<', k, need], [store, i8, dst, k, [load, i8, mp, k]], ['$x23', k, 1]],
                                    [
                                        '$x12',
                                        shani,
                                        ['call-void', "rt_sha256_blocks_shani", scratch, ['+', ['ptr->i64', scratch], 32], 1],
                                        ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', ['ptr->i64', scratch], 32], 1]
                                    ],
                                    ['$x10', fill, 0, mpos, need]
                                ],
                                [
                                    'let',
                                    [[k, i64, 0], [dst, ptr, ['ptr+', mblk, fill]]],
                                    [while, ['<', k, mlen], [store, i8, dst, k, [load, i8, mp, k]], ['$x23', k, 1]],
                                    ['$x23', fill, mlen],
                                    ['set!', mpos, mlen]
                                ]
                            ]
                        ]
                    ],
                    [
                        'if',
                        ['>=', ['-', mlen, mpos], 64],
                        [
                            '$x9',
                            [nb, [shr, ['-', mlen, mpos], 6]],
                            [
                                '$x12',
                                shani,
                                ['call-void', "rt_sha256_blocks_shani", scratch, ['+', mp_i64, mpos], nb],
                                ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', mp_i64, mpos], nb]
                            ],
                            ['$x23', mpos, [shl, nb, 6]]
                        ]
                    ],
                    [
                        'let',
                        [[mrem, i64, ['-', mlen, mpos]], [msrc, ptr, ['ptr+', mp, mpos]], [mi, i64, 0]],
                        [while, ['<', mi, mrem], [store, i8, mblk, ['+', fill, mi], [load, i8, msrc, mi]], ['$x23', mi, 1]],
                        ['$x23', fill, mrem]
                    ],
                    ['$x4', mblk, fill, 128],
                    [
                        '$x9',
                        [zi, ['+', fill, 1]],
                        [
                            'if',
                            ['>=', fill, 56],
                            [
                                progn,
                                [while, ['<', zi, 120], ['$x4', mblk, zi, 0], ['$x23', zi, 1]],
                                [store, i64, mblk, 120, tot_bits_be],
                                [
                                    '$x12',
                                    shani,
                                    ['call-void', "rt_sha256_blocks_shani", scratch, ['+', ['ptr->i64', scratch], 32], 2],
                                    ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', ['ptr->i64', scratch], 32], 2]
                                ]
                            ],
                            [
                                progn,
                                [while, ['<', zi, 56], ['$x4', mblk, zi, 0], ['$x23', zi, 1]],
                                [store, i64, mblk, 56, tot_bits_be],
                                [
                                    '$x12',
                                    shani,
                                    ['call-void', "rt_sha256_blocks_shani", scratch, ['+', ['ptr->i64', scratch], 32], 1],
                                    ['call-void', "rt_w1d_sha256_blocks_scalar", scratch, ['+', ['ptr->i64', scratch], 32], 1]
                                ]
                            ]
                        ]
                    ]
                ]
            ],
            [
                'let',
                [[op, ptr, ['i64->ptr', ['+', out_obj, 16]]], [wi, i64, 0]],
                [
                    while,
                    ['<=', ['+', wi, 4], olen],
                    [store, i32, op, wi, [bswap32, [load, i32, scratch, wi]]],
                    ['$x23', wi, 4]
                ],
                [
                    '$x11',
                    ['<', wi, olen],
                    [store, i32, mblk, 0, [bswap32, [load, i32, scratch, wi]]],
                    [
                        '$x9',
                        [bi, 0, 'rem', ['-', olen, wi]],
                        [while, ['<', bi, 'rem'], [store, i8, op, ['+', wi, bi], [load, i8, mblk, bi]], ['$x23', bi, 1]]
                    ]
                ]
            ],
            [
                '$x9',
                [base, ['ptr->i64', scratch], zi, 0],
                [while, ['<', zi, wipe_n], ['store-rel', i64, ['i64->ptr', ['+', base, zi]], 0, 0], ['$x23', zi, 8]]
            ],
            [fence],
            [ret, ['i64->val', ['or', out_obj, 2]]]
        ]
    ]].

%% Frameless tailcall entrypoint `bytes-sha256-from-midstate(st32, hdr, msg, prefix_bytes, out_len)` plus slow/error helpers.
% local
xa_air_rt_w1d_sha256_from_mid_builtin() ->
    [
        [
            routine,
            "rt_w1d_sha256_mid_bad_arg",
            nil,
            '->',
            [val],
            [attrs, noguard, noreturn],
            ['call-void', "rt_fatal_str", [data, "rt_d_sha256_mid_bad_arg"]],
            [ret, [nil]]
        ],
        [
            routine,
            "rt_w1d_sha256_from_mid_slow",
            [[st32, val], [hdr, val], [msg, val], [pfx_v, val], [olen_v, val]],
            val,
            [
                '$x9',
                [pfx, [sar, ['val->i64', pfx_v], 3], olen, [sar, ['val->i64', olen_v], 3]],
                [
                    'if',
                    ['==', ['tc-load', sandbox], 2],
                    [
                        '$x9',
                        [hl, ['$x6', ['-', ['val->i64', hdr], 2], 8], ml, ['$x6', ['-', ['val->i64', msg], 2], 8]],
                        ['call-void', "rt_w1d_sb_charge", ['+', 1, [shr, ['+', ['+', hl, ml], 8], 6]]]
                    ]
                ],
                [
                    'let*',
                    [
                        [out, val, [call, "rt_str_alloc", olen]],
                        [
                            '$x2',
                            os,
                            ['-', ['val->i64', st32], 2],
                            oh,
                            ['-', ['val->i64', hdr], 2],
                            om,
                            ['-', ['val->i64', msg], 2],
                            ml,
                            ['$x6', om, 8],
                            oo,
                            ['-', ['val->i64', out], 2]
                        ]
                    ],
                    [tailcall, "rt_w1d_sha256_from_mid_raw", ['+', os, 16], oh, ['+', om, 16], ml, pfx, oo]
                ]
            ]
        ],
        [
            routine,
            "rt_b_bytes_sha256_from_midstate",
            [[st32, val], [hdr, val], [msg, val], [pfx_v, val], [olen_v, val]],
            val,
            [
                '$x9',
                [
                    ws,
                    ['val->i64', st32],
                    wh,
                    ['val->i64', hdr],
                    wm,
                    ['val->i64', msg],
                    wp,
                    ['val->i64', pfx_v],
                    wo,
                    ['val->i64', olen_v]
                ],
                [
                    '$x16',
                    ['or', ['!=', ['and', ws, 7], 2], ['!=', ['and', wh, 7], 2], ['!=', ['and', wm, 7], 2]],
                    "rt_w1d_err_not_str_val"
                ],
                ['$x16', ['or', ['!=', ['and', wp, 7], 0], ['!=', ['and', wo, 7], 0]], "rt_w1d_err_not_num_val"],
                [
                    '$x8',
                    [
                        os0,
                        ['-', ws, 2],
                        oh0,
                        ['-', wh, 2],
                        om0,
                        ['-', wm, 2],
                        pfx,
                        [sar, wp, 3],
                        olen,
                        [sar, wo, 3],
                        hlen,
                        ['$x6', oh0, 8],
                        mlen,
                        ['$x6', om0, 8]
                    ],
                    [
                        '$x16',
                        [
                            'or',
                            ['!=', ['$x6', os0, 8], 32],
                            ['<', pfx, 0],
                            ['!=', ['and', pfx, 63], 0],
                            ['>', pfx, 72057594037927936],
                            ['<', olen, 1],
                            ['>', olen, 32],
                            ['>', ['+', hlen, mlen], 536870912]
                        ],
                        "rt_w1d_sha256_mid_bad_arg"
                    ],
                    [
                        '$x8',
                        [totb, ['and', ['+', olen, 24], -8], hp0, ['hp-get'], lim, ['hl-get'], nxt, ['+', hp0, totb]],
                        [
                            '$x16',
                            [
                                'or',
                                ['==', ['tc-load', sandbox], 2],
                                ['!=', ['tc-load', 'arena-depth'], 0],
                                ['u<', nxt, hp0],
                                ['u>', nxt, lim]
                            ],
                            "rt_w1d_sha256_from_mid_slow",
                            st32,
                            hdr,
                            msg,
                            pfx_v,
                            olen_v
                        ],
                        ['hp-set', nxt],
                        [
                            'let',
                            [[op, ptr, ['i64->ptr', hp0]]],
                            ['$x3', op, 0, ['or', [shl, totb, 8], 16], 8, olen],
                            [store, i64, ['i64->ptr', nxt], -8, 0],
                            [tailcall, "rt_w1d_sha256_from_mid_raw", ['+', os0, 16], oh0, ['+', om0, 16], mlen, pfx, hp0]
                        ]
                    ]
                ]
            ]
        ]
    ].

%% Frameless tailcall entrypoint `bytes-sha256-slice(hdr, data, off, slen) -> str(32)` computing zero-copy
%% SHA-256(hdr || data[off..off+slen)) via the shared SHA-NI / scalar streaming core.
% local
xa_air_rt_w1d_sha256_slice_builtin() ->
    [
        [
            routine,
            "rt_w1d_sha256_slice_bad_arg",
            nil,
            '->',
            [val],
            [attrs, noguard, noreturn],
            ['call-void', "rt_fatal_str", [data, "rt_d_sha256_slice_bad_arg"]],
            [ret, [nil]]
        ],
        [
            routine,
            "rt_w1d_sha256_slice_slow",
            [[hdr, val], [data, val], [off_v, val], [slen_v, val]],
            val,
            [
                '$x9',
                [off, [sar, ['val->i64', off_v], 3], slen, [sar, ['val->i64', slen_v], 3]],
                [
                    'if',
                    ['==', ['tc-load', sandbox], 2],
                    [
                        '$x9',
                        [hl, ['$x6', ['-', ['val->i64', hdr], 2], 8]],
                        ['call-void', "rt_w1d_sb_charge", ['+', 1, [shr, ['+', ['+', hl, slen], 8], 6]]]
                    ]
                ],
                [
                    'let*',
                    [
                        [out, val, [call, "rt_str_alloc", 32]],
                        [
                            '$x2',
                            oh,
                            ['-', ['val->i64', hdr], 2],
                            od,
                            ['-', ['val->i64', data], 2],
                            oo,
                            ['-', ['val->i64', out], 2]
                        ]
                    ],
                    [
                        tailcall,
                        "rt_w1d_sha256_from_mid_raw",
                        ['val->i64', [data, "rt_d_sha_h0"]],
                        oh,
                        ['+', ['+', od, 16], off],
                        slen,
                        0,
                        oo
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_b_bytes_sha256_slice",
            [[hdr, val], [data, val], [off_v, val], [slen_v, val]],
            val,
            [
                '$x9',
                [wh, ['val->i64', hdr], wd, ['val->i64', data], wo, ['val->i64', off_v], wl, ['val->i64', slen_v]],
                ['$x16', ['or', ['!=', ['and', wh, 7], 2], ['!=', ['and', wd, 7], 2]], "rt_w1d_err_not_str_val"],
                ['$x16', ['or', ['!=', ['and', wo, 7], 0], ['!=', ['and', wl, 7], 0]], "rt_w1d_err_not_num_val"],
                [
                    '$x8',
                    [
                        oh0,
                        ['-', wh, 2],
                        od0,
                        ['-', wd, 2],
                        off,
                        [sar, wo, 3],
                        slen,
                        [sar, wl, 3],
                        hlen,
                        ['$x6', oh0, 8],
                        dlen,
                        ['$x6', od0, 8]
                    ],
                    [
                        '$x16',
                        [
                            'or',
                            ['<', off, 0],
                            ['<', slen, 0],
                            ['>', off, dlen],
                            ['>', slen, ['-', dlen, off]],
                            ['>', ['+', hlen, slen], 536870912]
                        ],
                        "rt_w1d_sha256_slice_bad_arg"
                    ],
                    [
                        '$x8',
                        [hp0, ['hp-get'], lim, ['hl-get'], nxt, ['+', hp0, 56]],
                        [
                            '$x16',
                            [
                                'or',
                                ['==', ['tc-load', sandbox], 2],
                                ['!=', ['tc-load', 'arena-depth'], 0],
                                ['u<', nxt, hp0],
                                ['u>', nxt, lim]
                            ],
                            "rt_w1d_sha256_slice_slow",
                            hdr,
                            data,
                            off_v,
                            slen_v
                        ],
                        ['hp-set', nxt],
                        [
                            'let',
                            [[op, ptr, ['i64->ptr', hp0]]],
                            ['$x3', op, 0, 14352, 8, 32, 48, 0],
                            [
                                tailcall,
                                "rt_w1d_sha256_from_mid_raw",
                                ['val->i64', [data, "rt_d_sha_h0"]],
                                oh0,
                                ['+', ['+', od0, 16], off],
                                slen,
                                0,
                                hp0
                            ]
                        ]
                    ]
                ]
            ]
        ]
    ].

%% Sharded MADV_DONTDUMP cache acquisition and rollback helpers for QUIC v1 packet protection SecretSlots.
%% Bundle layout in SecretSlot `h`: `aead_key(16/32) || iv(12) || hp_key(16/32)` (44 B suite 1, 76 B suites 2..3).
% local
xa_air_rt_w1d_sslot_quic_cache() ->
    [[
        routine,
        "rt_w1d_sslot_gcm_abort",
        [[ep, i64]],
        '->',
        nil,
        [attrs, noguard],
        ['$x13', ep, [ret]],
        [
            'let',
            [[e, ptr, ['i64->ptr', ep]]],
            ['call-void', "rt_w1d_sslot_ent_lock", e],
            ['store-rel', i64, e, 0, 0],
            ['store-rel', i64, e, 16, 0],
            [
                '$x9',
                [u, ['-', [load, i64, e, 32], 1]],
                [store, i64, e, 32, u],
                ['$x13', u, ['call-void', "rt_w1d_sslot_ent_zero", e]]
            ],
            ['call-void', "rt_w1d_sslot_ent_unlock", e]
        ]
    ], [routine, "rt_w1d_sslot_quic_acquire", [['$x7', h, suite, fl], [rawbuf, ptr], [info, ptr]], i64, ['$x3', info, 0, 0, 8, 0, 16, 0], ['$x14', ['<=', h, 0], -1], [
        'let*',
        [
            [
                '$x2',
                kl,
                ['if', ['==', suite, 1], 16, 32],
                want,
                ['+', ['+', kl, 12], kl],
                calg,
                ['+', 30, suite],
                idx,
                ['and', h, 4095],
                gen,
                [shr, h, 12]
            ],
            [hdr, ptr, ['i64->ptr', [call, "rt_w1d_sslot_hdr"]]],
            ['$x2', tbl, ['load-acq', i64, hdr, 8], hasc, 0, x64p, 0]
        ],
        [
            impl,
            ['x86-64', [progn, ['$x10', hasc, 1, x64p, 1]]],
            [aarch64, ['set!', hasc, 1]],
            [portable, ['set!', hasc, 0]]
        ],
        ['$x14', ['or', ['<=', gen, 0], ['==', tbl, 0]], -1],
        [
            'let',
            [[sp, ptr, ['i64->ptr', ['+', tbl, [shl, idx, 7]]]]],
            [
                'if',
                [
                    'and',
                    ['or', ['==', suite, 1], ['==', suite, 2]],
                    ['and', ['!=', hasc, 0], ['!=', ['and', fl, 2], 0]]
                ],
                [
                    '$x8',
                    [c0, ['load-acq', i64, hdr, 32], ctbl, ['$x12', c0, c0, [call, "rt_w1d_sslot_gcm_table"]]],
                    [
                        '$x12',
                        ctbl,
                        [
                            '$x9',
                            [sh, 0, st_p, 1, k, 0],
                            [
                                impl,
                                [wasm32, [progn]],
                                [
                                    portable,
                                    ['$x9', [b, ['tc-load', base]], ['set!', sh, ['and', ['+', [shr, b, 14], [shr, b, 18]], 15]]],
                                    ['$x15', ['!=', ['$x6', ['sym-addr', "rt_multicore_active"], 0], 0], st_p, 0]
                                ]
                            ],
                            [
                                '$x9',
                                [sbase, ['+', ctbl, [shl, sh, 15]]],
                                [
                                    while,
                                    ['<', k, 4],
                                    [
                                        'let*',
                                        [
                                            [ep, i64, ['+', sbase, [shl, ['and', ['+', ['+', h, calg], k], 15], 11]]],
                                            [e, ptr, ['i64->ptr', ep]]
                                        ],
                                        [
                                            'if',
                                            [
                                                'and',
                                                ['==', ['load-acq', i64, e, 0], h],
                                                [
                                                    'and',
                                                    ['==', [load, i64, e, 8], calg],
                                                    ['and', ['==', [load, i64, e, 24], fl], ['==', ['load-acq', i64, e, 16], 2]]
                                                ]
                                            ],
                                            [
                                                '$x12',
                                                st_p,
                                                ['if', ['==', [load, i64, sp, 0], gen], [progn, ['$x3', info, 0, ep, 8, 2], [ret, 1]], [ret, -1]],
                                                [
                                                    progn,
                                                    ['call-void', "rt_w1d_sslot_ent_lock", e],
                                                    [
                                                        'if',
                                                        [
                                                            'and',
                                                            ['==', [load, i64, e, 0], h],
                                                            ['and', ['==', [load, i64, e, 8], calg], ['and', ['==', [load, i64, e, 24], fl], ['==', ['load-acq', i64, e, 16], 2]]]
                                                        ],
                                                        [
                                                            'if',
                                                            ['==', ['load-acq', i64, sp, 0], gen],
                                                            [progn, [store, i64, e, 32, ['+', [load, i64, e, 32], 1]], ['call-void', "rt_w1d_sslot_ent_unlock", e], ['$x3', info, 0, ep, 8, 2], [ret, 1]],
                                                            [progn, ['call-void', "rt_w1d_sslot_ent_unlock", e], [ret, -1]]
                                                        ]
                                                    ],
                                                    ['call-void', "rt_w1d_sslot_ent_unlock", e]
                                                ]
                                            ]
                                        ]
                                    ],
                                    ['$x23', k, 1]
                                ],
                                ['$x14', ['!=', [call, "rt_w1d_sslot_meta_len", h], want], -1],
                                ['call-void', "rt_w1d_sslot_mark_shard", sh],
                                ['set!', k, 0],
                                [
                                    while,
                                    ['<', k, 4],
                                    [
                                        'let*',
                                        [
                                            [ep, i64, ['+', sbase, [shl, ['and', ['+', ['+', h, calg], k], 15], 11]]],
                                            [e, ptr, ['i64->ptr', ep]]
                                        ],
                                        [
                                            '$x11',
                                            ['==', ['load-acq', i64, e, 32], 0],
                                            ['call-void', "rt_w1d_sslot_ent_lock", e],
                                            [
                                                '$x13',
                                                [load, i64, e, 32],
                                                [
                                                    '$x9',
                                                    [got, [call, "rt_w1d_sslot_read", h, rawbuf]],
                                                    [
                                                        'if',
                                                        ['and', ['==', got, want], ['==', ['load-acq', i64, sp, 0], gen]],
                                                        [
                                                            progn,
                                                            ['$x12', [load, i64, e, 16], ['call-void', "rt_w1d_sslot_ent_zero", e]],
                                                            ['$x3', e, 8, calg, 24, fl, 32, 1],
                                                            [memcpy, ['ptr+', e, 40], ['ptr+', rawbuf, kl], 12],
                                                            ['if', ['or', ['==', suite, 2], ['==', x64p, 0]], [memcpy, ['ptr+', e, 1600], ['ptr+', rawbuf, ['+', kl, 12]], kl]],
                                                            ['store-rel', i64, e, 16, 1],
                                                            ['store-rel', i64, e, 0, h],
                                                            ['call-void', "rt_w1d_sslot_ent_unlock", e],
                                                            ['$x3', info, 0, ep, 8, 1, 16, ['ptr->i64', rawbuf]],
                                                            [ret, 1]
                                                        ],
                                                        [
                                                            progn,
                                                            ['call-void', "rt_w1d_aead_zero_buf", rawbuf, 96],
                                                            ['call-void', "rt_w1d_sslot_ent_unlock", e],
                                                            [ret, -1]
                                                        ]
                                                    ]
                                                ]
                                            ],
                                            ['call-void', "rt_w1d_sslot_ent_unlock", e]
                                        ]
                                    ],
                                    ['$x23', k, 1]
                                ]
                            ]
                        ]
                    ]
                ]
            ],
            [
                '$x9',
                [bp, [call, "rt_w1d_sslot_borrow", h, want, rawbuf]],
                ['$x14', ['==', bp, 0], -1],
                [store, i64, info, 16, bp],
                [ret, 1]
            ]
        ]
    ]]].

%% RFC 9001 Section 5 header protection (AES-128/256-ECB & ChaCha20), AEAD slow dispatch, and RFC 9000 App A.3 PN.
% local
xa_air_rt_w1d_sslot_quic_ops() ->
    [
        [
            routine,
            "rt_w1d_sslot_quic_decode_pn",
            [['$x7', largest, trunc_pn, pn_len]],
            i64,
            [
                '$x8',
                [
                    exp_pn,
                    ['+', largest, 1],
                    pn_win,
                    [shl, 1, [shl, pn_len, 3]],
                    pn_hwin,
                    [shr, pn_win, 1],
                    pn_mask,
                    ['-', pn_win, 1],
                    lim,
                    [shl, 1, 62],
                    cand,
                    ['or', ['and', exp_pn, ['xor', pn_mask, -1]], ['and', trunc_pn, pn_mask]]
                ],
                [
                    '$x14',
                    ['and', ['<=', cand, ['-', exp_pn, pn_hwin]], ['<', cand, ['-', lim, pn_win]]],
                    ['+', cand, pn_win]
                ],
                ['$x14', ['and', ['>', cand, ['+', exp_pn, pn_hwin]], ['>=', cand, pn_win]], ['-', cand, pn_win]],
                [ret, cand]
            ]
        ],
        [
            routine,
            "rt_w1d_sslot_quic_hp",
            [['$x7', suite, fl, hpp, cep, cmode, samplep, maskp]],
            '->',
            nil,
            [attrs, noguard],
            [
                'if',
                ['or', ['==', suite, 1], ['==', suite, 2]],
                [
                    '$x9',
                    [c5, 0],
                    [impl, ['x86-64', ['set!', c5, 1]], [aarch64, ['set!', c5, 1]], [portable, ['set!', c5, 0]]],
                    [
                        'if',
                        ['and', ['!=', ['and', fl, 2], 0], ['!=', c5, 0], ['!=', cep, 0]],
                        [
                            'let',
                            [[ctx, ptr, [alloca, 40]]],
                            ['$x3', ctx, 0, hpp, 8, samplep, 16, maskp, 24, ['+', cep, 1536], 32, cmode],
                            [
                                'if',
                                ['==', suite, 1],
                                [call, "rt_aead_aes128_ecb_hw", ['ptr->i64', ctx]],
                                [call, "rt_aead_aes256_ecb_hw", ['ptr->i64', ctx]]
                            ],
                            [ret]
                        ]
                    ],
                    [
                        '$x9',
                        [kp_use, ['if', ['and', ['!=', cep, 0], ['==', cmode, 2]], ['+', cep, 1600], hpp]],
                        [
                            '$x12',
                            ['and', fl, 2],
                            [
                                'let',
                                [[ctx, ptr, [alloca, 40]]],
                                ['$x3', ctx, 0, kp_use, 8, samplep, 16, maskp, 24, 0, 32, 0],
                                [
                                    'if',
                                    ['==', suite, 1],
                                    [call, "rt_aead_aes128_ecb_hw", ['ptr->i64', ctx]],
                                    [call, "rt_aead_aes256_ecb_hw", ['ptr->i64', ctx]]
                                ]
                            ],
                            [
                                progn,
                                ['call-void', "rt_w1d_aes_ecb_enc_sw_run", kp_use, ['if', ['==', suite, 1], 10, 14], samplep, maskp],
                                ['call-void', "rt_w1d_aes_scrub_stack"]
                            ]
                        ]
                    ],
                    [ret]
                ]
            ],
            [
                'let*',
                [[ctr, i64, [zext, i64, [load, i32, ['i64->ptr', samplep], 0]]], [blk, ptr, [alloca, 64]]],
                ['call-void', "rt_w1d_chacha20_block_hw", hpp, ['+', samplep, 4], ctr, ['ptr->i64', blk], fl],
                [store, i64, ['i64->ptr', maskp], 0, [load, i64, blk, 0]],
                ['call-void', "rt_w1d_aead_zero_buf", blk, 64]
            ]
        ],
        [
            routine,
            "rt_w1d_sslot_quic_aead",
            [['$x7', suite, fl, kp, cep, cmode, np, ap, alen, ip, plen, op, tagp, isdec]],
            i64,
            [
                'if',
                ['or', ['==', suite, 1], ['==', suite, 2]],
                [
                    'let',
                    [[ctx, ptr, [alloca, 112]]],
                    [
                        '$x3',
                        ctx,
                        0,
                        kp,
                        8,
                        np,
                        16,
                        ap,
                        24,
                        alen,
                        32,
                        ip,
                        40,
                        plen,
                        48,
                        op,
                        56,
                        tagp,
                        64,
                        isdec,
                        72,
                        fl,
                        80,
                        12,
                        88,
                        cep,
                        96,
                        cmode,
                        104,
                        0
                    ],
                    [
                        '$x12',
                        ['and', fl, 2],
                        [
                            'if',
                            ['==', suite, 1],
                            [ret, [call, "rt_aead_aes128_gcm_hw", ['ptr->i64', ctx]]],
                            [ret, [call, "rt_aead_aes256_gcm_hw", ['ptr->i64', ctx]]]
                        ],
                        [ret, [call, "rt_w1d_aes_gcm_sw", ctx, ['if', ['==', suite, 1], 10, 14]]]
                    ]
                ]
            ],
            [
                '$x12',
                ['and', fl, 68],
                [
                    'let',
                    [[ctx, ptr, [alloca, 88]]],
                    ['call-void', "rt_w1d_cc_ctx_init", ctx, kp, np, ap, alen],
                    [ret, [call, "rt_w1d_cc_aead_hw", ctx, ip, plen, op, isdec]]
                ]
            ],
            [
                'let',
                [[otk, ptr, [alloca, 64]], [ok, i64, 0]],
                ['call-void', "rt_w1d_chacha20_block_sw", kp, np, 0, otk],
                [
                    '$x13',
                    isdec,
                    [
                        progn,
                        ['if', ['>', plen, 0], ['call-void', "rt_w1d_chacha20_xor_sw", kp, np, 1, ip, plen, op]],
                        ['call-void', "rt_w1d_poly1305_aead", otk, ap, alen, op, plen, tagp],
                        ['set!', ok, 1]
                    ],
                    [
                        'let',
                        [[tag, ptr, [alloca, 16]]],
                        ['call-void', "rt_w1d_poly1305_aead", otk, ap, alen, ip, plen, ['ptr->i64', tag]],
                        [
                            '$x11',
                            ['==', [call, "rt_w1d_aead_tag_eq", ['ptr->i64', tag], tagp], 1],
                            ['if', ['>', plen, 0], ['call-void', "rt_w1d_chacha20_xor_sw", kp, np, 1, ip, plen, op]],
                            ['set!', ok, 1]
                        ],
                        ['call-void', "rt_w1d_aead_zero_buf", tag, 16]
                    ]
                ],
                ['call-void', "rt_w1d_aead_zero_buf", otk, 64],
                [ret, ok]
            ]
        ]
    ].

%% Raw-pointer QUIC v1 packet seal executor (`rt_w1d_sslot_quic_seal_exec`).
% local
xa_air_rt_w1d_sslot_quic_seal_exec() ->
    [[
        routine,
        "rt_w1d_sslot_quic_seal_exec",
        [['$x7', suite, h, pn, pn_off, pn_len, ip, pt_len, op]],
        '->',
        [i64],
        [attrs, noguard, noinline],
        [
            'let*',
            [
                [fl, i64, [call, "rt_w1d_aead_hw_flags"]],
                [rawbuf, ptr, [alloca, 96]],
                [info, ptr, [alloca, 24]],
                [acq, i64, [call, "rt_w1d_sslot_quic_acquire", h, suite, fl, rawbuf, info]]
            ],
            ['$x14', ['<', acq, 0], -1],
            [
                'let*',
                [
                    [
                        '$x2',
                        cep,
                        [load, i64, info, 0],
                        cmode,
                        [load, i64, info, 8],
                        basep,
                        [load, i64, info, 16],
                        kl,
                        ['if', ['==', suite, 1], 16, 32],
                        kp,
                        ['if', ['==', cmode, 2], 0, basep],
                        ivp,
                        ['if', ['==', cmode, 2], ['+', cep, 40], ['+', basep, kl]],
                        hpp,
                        ['if', ['==', cmode, 2], ['+', cep, 1600], ['+', basep, ['+', kl, 12]]],
                        hdr_len,
                        ['+', pn_off, pn_len]
                    ],
                    [optr, ptr, ['i64->ptr', op]],
                    [iv, ptr, ['i64->ptr', ivp]],
                    [b0, i64, ['or', ['and', ['$x5', optr, 0], 252], ['-', pn_len, 1]]],
                    [nonce, ptr, [alloca, 16]],
                    [mask, ptr, [alloca, 16]],
                    ['$x2', ok, 0, mc, 0]
                ],
                ['$x4', optr, 0, b0],
                [
                    'if',
                    ['==', pn_len, 4],
                    [store, i32, ['i64->ptr', ['+', op, pn_off]], 0, [bswap32, [trunc, i32, pn]]],
                    [
                        '$x9',
                        [j, 0],
                        [
                            while,
                            ['<', j, pn_len],
                            [
                                '$x4',
                                ['i64->ptr', ['+', op, ['+', pn_off, j]]],
                                0,
                                ['and', [shr, pn, [shl, ['-', ['-', pn_len, 1], j], 3]], 255]
                            ],
                            ['$x23', j, 1]
                        ]
                    ]
                ],
                [store, i32, nonce, 0, [load, i32, iv, 0]],
                [
                    store,
                    i32,
                    nonce,
                    4,
                    [
                        trunc,
                        i32,
                        ['xor', [zext, i64, [load, i32, iv, 4]], [zext, i64, [bswap32, [trunc, i32, [shr, pn, 32]]]]]
                    ]
                ],
                [
                    store,
                    i32,
                    nonce,
                    8,
                    [trunc, i32, ['xor', [zext, i64, [load, i32, iv, 8]], [zext, i64, [bswap32, [trunc, i32, pn]]]]]
                ],
                [
                    'if',
                    ['and', ['or', ['==', suite, 1], ['==', suite, 2]], ['!=', ['and', fl, 2], 0]],
                    [
                        'let',
                        [[ctx, ptr, [alloca, 112]]],
                        [
                            '$x3',
                            ctx,
                            0,
                            kp,
                            8,
                            ['ptr->i64', nonce],
                            16,
                            op,
                            24,
                            hdr_len,
                            32,
                            ip,
                            40,
                            pt_len,
                            48,
                            ['+', op, hdr_len],
                            56,
                            ['+', op, ['+', hdr_len, pt_len]],
                            64,
                            0,
                            72,
                            fl,
                            80,
                            12,
                            88,
                            cep,
                            96,
                            cmode,
                            104,
                            0
                        ],
                        ['set!', ok, [call, "rt_w1d_aes_gcm_hw_cached", ctx, suite, cmode, pt_len]]
                    ],
                    [
                        'set!',
                        ok,
                        [
                            call,
                            "rt_w1d_sslot_quic_aead",
                            suite,
                            fl,
                            kp,
                            cep,
                            cmode,
                            ['ptr->i64', nonce],
                            op,
                            hdr_len,
                            ip,
                            pt_len,
                            ['+', op, hdr_len],
                            ['+', op, ['+', hdr_len, pt_len]],
                            0
                        ]
                    ]
                ],
                [
                    'if',
                    ['==', ok, 1],
                    [
                        '$x9',
                        [b0_mask, ['-', 31, ['and', [shr, b0, 3], 16]], c5, 0],
                        [impl, ['x86-64', ['set!', c5, 1]], [aarch64, ['set!', c5, 1]], [portable, ['set!', c5, 0]]],
                        [
                            'if',
                            [
                                'and',
                                ['or', ['==', suite, 1], ['==', suite, 2]],
                                ['and', ['!=', ['and', fl, 2], 0], ['and', ['!=', c5, 0], ['!=', cep, 0]]]
                            ],
                            [
                                'let',
                                [[ectx, ptr, [alloca, 40]]],
                                [
                                    '$x3',
                                    ectx,
                                    0,
                                    hpp,
                                    8,
                                    ['+', op, ['+', pn_off, 4]],
                                    16,
                                    ['ptr->i64', mask],
                                    24,
                                    ['+', cep, 1536],
                                    32,
                                    cmode
                                ],
                                [
                                    'if',
                                    ['==', suite, 1],
                                    [call, "rt_aead_aes128_ecb_hw", ['ptr->i64', ectx]],
                                    [call, "rt_aead_aes256_ecb_hw", ['ptr->i64', ectx]]
                                ]
                            ],
                            [
                                'call-void',
                                "rt_w1d_sslot_quic_hp",
                                suite,
                                fl,
                                hpp,
                                cep,
                                cmode,
                                ['+', op, ['+', pn_off, 4]],
                                ['ptr->i64', mask]
                            ]
                        ],
                        ['$x4', optr, 0, ['xor', b0, ['and', ['$x5', mask, 0], b0_mask]]],
                        [
                            'if',
                            ['==', pn_len, 4],
                            [
                                'let',
                                [[pptr, ptr, ['i64->ptr', ['+', op, pn_off]]]],
                                [
                                    store,
                                    i32,
                                    pptr,
                                    0,
                                    [trunc, i32, ['xor', [zext, i64, [load, i32, pptr, 0]], [zext, i64, [load, i32, mask, 1]]]]
                                ]
                            ],
                            [
                                '$x9',
                                [j, 0],
                                [
                                    while,
                                    ['<', j, pn_len],
                                    [
                                        'let*',
                                        [[pptr, ptr, ['i64->ptr', ['+', op, ['+', pn_off, j]]]], [cur, i64, ['$x5', pptr, 0]]],
                                        ['$x4', pptr, 0, ['xor', cur, ['$x5', mask, ['+', 1, j]]]]
                                    ],
                                    ['$x23', j, 1]
                                ]
                            ]
                        ]
                    ]
                ],
                [impl, [wasm32, [progn]], [portable, ['set!', mc, ['$x6', ['sym-addr', "rt_multicore_active"], 0]]]],
                [
                    'if',
                    ['and', ['!=', cep, 0], ['or', ['!=', cmode, 2], ['!=', mc, 0]]],
                    [
                        'if',
                        ['and', ['==', cmode, 1], ['!=', ok, 1]],
                        ['call-void', "rt_w1d_sslot_gcm_abort", cep],
                        ['call-void', "rt_w1d_sslot_gcm_release", cep, cmode]
                    ]
                ],
                ['if', ['==', basep, ['ptr->i64', rawbuf]], ['call-void', "rt_w1d_aead_zero_buf", rawbuf, 96]],
                ['store-rel', i64, nonce, 0, 0],
                ['store-rel', i64, nonce, 8, 0],
                ['store-rel', i64, mask, 0, 0],
                ['store-rel', i64, mask, 8, 0],
                [ret, ok]
            ]
        ]
    ]].

%% Zero-allocation QUIC v1 packet seal builtin entrypoints (`secret-slot-quic-1rtt-seal-into`).
% local
xa_air_rt_w1d_sslot_quic_seal_into() ->
    [
        [
            routine,
            "rt_w1d_sslot_quic_seal_into",
            [
                [affine, i64],
                [pkt, val],
                [suitev, val],
                [hv, val],
                [pnv, val],
                [pnoffv, val],
                [pnlenv, val],
                [pt, val],
                [ptlenv, val]
            ],
            '->',
            [val],
            [
                '$x9',
                [
                    dw,
                    ['val->i64', pkt],
                    sw,
                    ['val->i64', pt],
                    ws,
                    ['val->i64', suitev],
                    wh,
                    ['val->i64', hv],
                    wo,
                    ['val->i64', pnoffv],
                    wl,
                    ['val->i64', pnlenv],
                    wpl,
                    ['val->i64', ptlenv]
                ],
                ['$x16', ['!=', ['and', dw, 7], 5], "rt_w1d_err_not_u8v_val", dw],
                ['$x16', ['!=', ['and', ['$x6', dw, -5], 248], 248], "rt_w1d_err_not_u8v_val", dw],
                ['$x16', ['!=', ['and', sw, 7], 5], "rt_w1d_err_not_u8v_val", sw],
                ['$x16', ['!=', ['and', ['$x6', sw, -5], 248], 248], "rt_w1d_err_not_u8v_val", sw],
                [
                    '$x11',
                    ['!=', ['and', ['or', ['or', ws, wh], ['or', ['or', wo, wl], wpl]], 7], 0],
                    ['call-void', "rt_err_not_num"],
                    [ret, [nil]]
                ],
                [
                    '$x8',
                    [
                        pn,
                        [call, "rt_w1d_val_to_i64", pnv],
                        suite,
                        [sar, ws, 3],
                        h,
                        [sar, wh, 3],
                        pn_off,
                        [sar, wo, 3],
                        pn_len,
                        [sar, wl, 3],
                        pt_len,
                        [sar, wpl, 3],
                        dlen,
                        ['$x6', dw, 3],
                        srclen,
                        ['$x6', sw, 3],
                        same,
                        ['if', ['==', dw, sw], 1, 0],
                        u32lim,
                        [shl, 1, 32]
                    ],
                    [
                        '$x11',
                        ['or', ['<', suite, 1], ['>', suite, 3], ['<', pn, 0], ['>=', pn, [shl, 1, 62]]],
                        ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]],
                        [ret, [nil]]
                    ],
                    [
                        '$x16',
                        [
                            'or',
                            ['<', pn_off, 1],
                            ['<', pn_len, 1],
                            ['>', pn_len, 4],
                            ['<', pt_len, 0],
                            ['<', ['+', pn_len, pt_len], 4]
                        ],
                        "rt_prim_oob_val"
                    ],
                    [
                        'if',
                        ['or', ['>=', pt_len, u32lim], ['>', pn_off, ['-', dlen, pn_len]]],
                        [
                            'if',
                            ['>=', pt_len, u32lim],
                            [progn, ['call-void', "rt_fatal_str", [data, "rt_d_aead_too_long"]], [ret, [nil]]],
                            [tailcall, "rt_prim_oob_val"]
                        ]
                    ],
                    [
                        '$x9',
                        [hdr_len, ['+', pn_off, pn_len]],
                        [
                            '$x11',
                            ['>=', hdr_len, u32lim],
                            ['call-void', "rt_fatal_str", [data, "rt_d_aead_too_long"]],
                            [ret, [nil]]
                        ],
                        [
                            '$x16',
                            ['or', ['<', ['-', dlen, hdr_len], 16], ['>', pt_len, ['-', ['-', dlen, hdr_len], 16]]],
                            "rt_prim_oob_val"
                        ],
                        [
                            '$x13',
                            same,
                            ['$x16', ['>', pt_len, srclen], "rt_prim_oob_val"],
                            ['$x16', ['>', pt_len, ['-', srclen, hdr_len]], "rt_prim_oob_val"]
                        ],
                        [
                            '$x9',
                            [sb, ['tc-load', sandbox], reuse, 0, obj, 0, dobj, ['-', ['val->i64', pkt], 5]],
                            [
                                '$x15',
                                [
                                    'and',
                                    ['!=', affine, 0],
                                    ['!=', sb, 2],
                                    [
                                        'or',
                                        [
                                            'and',
                                            ['==', ['tc-load', 'arena-base'], 0],
                                            ['and', ['u>=', dobj, ['tc-load', 'nursery-start']], ['u<', dobj, ['tc-load', 'nursery-end']]]
                                        ],
                                        ['==', [call, "rt_w1d_vec_writable", dobj], 1]
                                    ]
                                ],
                                reuse,
                                1
                            ],
                            [
                                'if',
                                ['==', sb, 2],
                                [
                                    'call-void',
                                    "rt_w1d_sb_charge",
                                    [
                                        '+',
                                        ['+', 2, [shr, ['+', hdr_len, pt_len], 4]],
                                        ['$x13', reuse, [shr, ['and', ['+', dlen, 23], -8], 6], 0]
                                    ]
                                ]
                            ],
                            [
                                'if',
                                ['==', reuse, 1],
                                ['set!', obj, ['-', ['val->i64', pkt], 5]],
                                [
                                    '$x9',
                                    [total, ['and', ['+', dlen, 23], -8]],
                                    ['set!', obj, [call, "rt_alloc", total]],
                                    [
                                        '$x9',
                                        [dsrc, ['-', ['val->i64', pkt], 5]],
                                        [memcpy, ['i64->ptr', ['+', obj, 8]], ['i64->ptr', ['+', dsrc, 8]], ['-', total, 8]],
                                        [store, i64, ['i64->ptr', obj], 0, ['and', ['$x6', dsrc, 0], -5]]
                                    ]
                                ]
                            ],
                            [
                                'let*',
                                [
                                    [res, val, ['i64->val', ['or', obj, 5]]],
                                    [
                                        '$x2',
                                        ip,
                                        ['+', ['+', ['val->i64', pt], 11], ['if', ['==', same, 1], hdr_len, 0]],
                                        op,
                                        ['+', ['val->i64', res], 11],
                                        rc,
                                        [call, "rt_w1d_sslot_quic_seal_exec", suite, h, pn, pn_off, pn_len, ip, pt_len, op]
                                    ]
                                ],
                                [
                                    '$x11',
                                    ['!=', rc, 1],
                                    [
                                        '$x13',
                                        rc,
                                        ['call-void', "rt_w1d_sslot_zero_bytes", ['i64->ptr', op], ['+', hdr_len, ['+', pt_len, 16]]]
                                    ],
                                    ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]],
                                    [ret, [nil]]
                                ],
                                [ret, res]
                            ]
                        ]
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_b_secret_slot_quic_1rtt_seal_into",
            [[pkt, val], [suite, val], [h, val], [pn, val], [pnoff, val], [pnlen, val], [pt, val], [ptlen, val]],
            val,
            [tailcall, "rt_w1d_sslot_quic_seal_into", 0, pkt, suite, h, pn, pnoff, pnlen, pt, ptlen]
        ],
        [
            routine,
            "rt_fbip_secret_slot_quic_1rtt_seal_into",
            [[pkt, val], [suite, val], [h, val], [pn, val], [pnoff, val], [pnlen, val], [pt, val], [ptlen, val]],
            val,
            [tailcall, "rt_w1d_sslot_quic_seal_into", 1, pkt, suite, h, pn, pnoff, pnlen, pt, ptlen]
        ]
    ].

%% Raw-pointer QUIC v1 packet open executor (`rt_w1d_sslot_quic_open_exec`).
% local
xa_air_rt_w1d_sslot_quic_open_exec() ->
    [[routine, "rt_w1d_sslot_quic_open_exec", [['$x7', suite, h, largest, pn_off, sp, op, pkt_len]], '->', [i64], [attrs, noguard, noinline], ['let*', [
        [fl, i64, [call, "rt_w1d_aead_hw_flags"]],
        [rawbuf, ptr, [alloca, 96]],
        [info, ptr, [alloca, 24]],
        [acq, i64, [call, "rt_w1d_sslot_quic_acquire", h, suite, fl, rawbuf, info]]
    ], ['$x14', ['<', acq, 0], -1], [
        'let*',
        [
            [
                '$x2',
                cep,
                [load, i64, info, 0],
                cmode,
                [load, i64, info, 8],
                basep,
                [load, i64, info, 16],
                kl,
                ['if', ['==', suite, 1], 16, 32],
                kp,
                ['if', ['==', cmode, 2], 0, basep],
                ivp,
                ['if', ['==', cmode, 2], ['+', cep, 40], ['+', basep, kl]],
                hpp,
                ['if', ['==', cmode, 2], ['+', cep, 1600], ['+', basep, ['+', kl, 12]]]
            ],
            [nonce, ptr, [alloca, 16]],
            [mask, ptr, [alloca, 16]],
            [sptr, ptr, ['i64->ptr', sp]],
            [optr, ptr, ['i64->ptr', op]],
            [iv, ptr, ['i64->ptr', ivp]],
            [c5, i64, 0]
        ],
        [impl, ['x86-64', ['set!', c5, 1]], [aarch64, ['set!', c5, 1]], [portable, ['set!', c5, 0]]],
        [
            'if',
            [
                'and',
                ['or', ['==', suite, 1], ['==', suite, 2]],
                ['and', ['!=', ['and', fl, 2], 0], ['and', ['!=', c5, 0], ['!=', cep, 0]]]
            ],
            [
                'let',
                [[ectx, ptr, [alloca, 40]]],
                [
                    '$x3',
                    ectx,
                    0,
                    hpp,
                    8,
                    ['+', sp, ['+', pn_off, 4]],
                    16,
                    ['ptr->i64', mask],
                    24,
                    ['+', cep, 1536],
                    32,
                    cmode
                ],
                [
                    'if',
                    ['==', suite, 1],
                    [call, "rt_aead_aes128_ecb_hw", ['ptr->i64', ectx]],
                    [call, "rt_aead_aes256_ecb_hw", ['ptr->i64', ectx]]
                ]
            ],
            [
                'call-void',
                "rt_w1d_sslot_quic_hp",
                suite,
                fl,
                hpp,
                cep,
                cmode,
                ['+', sp, ['+', pn_off, 4]],
                ['ptr->i64', mask]
            ]
        ],
        [
            '$x8',
            [
                prot_b0,
                ['$x5', sptr, 0],
                b0_mask,
                ['-', 31, ['and', [shr, prot_b0, 3], 16]],
                b0,
                ['xor', prot_b0, ['and', ['$x5', mask, 0], b0_mask]],
                pn_len,
                ['+', ['and', b0, 3], 1],
                hdr_len,
                ['+', pn_off, pn_len],
                pt_len,
                ['-', ['-', pkt_len, hdr_len], 16],
                trunc_pn,
                0
            ],
            [
                'if',
                ['and', ['!=', op, sp], ['>', pn_off, 1]],
                [memcpy, ['i64->ptr', ['+', op, 1]], ['i64->ptr', ['+', sp, 1]], ['-', pn_off, 1]]
            ],
            ['$x4', optr, 0, b0],
            [
                'if',
                ['==', pn_len, 4],
                [
                    'let',
                    [
                        [
                            pnb32,
                            i32,
                            [
                                trunc,
                                i32,
                                [
                                    'xor',
                                    [zext, i64, [load, i32, ['i64->ptr', ['+', sp, pn_off]], 0]],
                                    [zext, i64, [load, i32, mask, 1]]
                                ]
                            ]
                        ]
                    ],
                    [store, i32, ['i64->ptr', ['+', op, pn_off]], 0, pnb32],
                    ['set!', trunc_pn, [zext, i64, [bswap32, pnb32]]]
                ],
                [
                    '$x9',
                    [j, 0],
                    [
                        while,
                        ['<', j, pn_len],
                        [
                            '$x9',
                            [pnb, ['xor', ['$x5', ['i64->ptr', ['+', sp, ['+', pn_off, j]]], 0], ['$x5', mask, ['+', 1, j]]]],
                            ['set!', trunc_pn, ['or', [shl, trunc_pn, 8], pnb]],
                            ['$x4', ['i64->ptr', ['+', op, ['+', pn_off, j]]], 0, pnb]
                        ],
                        ['$x23', j, 1]
                    ]
                ]
            ],
            [
                '$x8',
                [
                    full_pn,
                    [call, "rt_w1d_sslot_quic_decode_pn", largest, trunc_pn, pn_len],
                    ok,
                    0,
                    aead_ran,
                    0,
                    mc,
                    0
                ],
                [
                    '$x11',
                    ['and', ['>=', full_pn, 0], ['<', full_pn, [shl, 1, 62]]],
                    [store, i32, nonce, 0, [load, i32, iv, 0]],
                    [
                        store,
                        i32,
                        nonce,
                        4,
                        [
                            trunc,
                            i32,
                            ['xor', [zext, i64, [load, i32, iv, 4]], [zext, i64, [bswap32, [trunc, i32, [shr, full_pn, 32]]]]]
                        ]
                    ],
                    [
                        store,
                        i32,
                        nonce,
                        8,
                        [
                            trunc,
                            i32,
                            ['xor', [zext, i64, [load, i32, iv, 8]], [zext, i64, [bswap32, [trunc, i32, full_pn]]]]
                        ]
                    ],
                    [
                        'if',
                        ['and', ['or', ['==', suite, 1], ['==', suite, 2]], ['!=', ['and', fl, 2], 0]],
                        [
                            'let',
                            [[ctx, ptr, [alloca, 112]]],
                            [
                                '$x3',
                                ctx,
                                0,
                                kp,
                                8,
                                ['ptr->i64', nonce],
                                16,
                                op,
                                24,
                                hdr_len,
                                32,
                                ['+', sp, hdr_len],
                                40,
                                pt_len,
                                48,
                                ['+', op, hdr_len],
                                56,
                                ['+', sp, ['+', hdr_len, pt_len]],
                                64,
                                1,
                                72,
                                fl,
                                80,
                                12,
                                88,
                                cep,
                                96,
                                cmode,
                                104,
                                0
                            ],
                            ['set!', ok, [call, "rt_w1d_aes_gcm_hw_cached", ctx, suite, cmode, pt_len]]
                        ],
                        [
                            'set!',
                            ok,
                            [
                                call,
                                "rt_w1d_sslot_quic_aead",
                                suite,
                                fl,
                                kp,
                                cep,
                                cmode,
                                ['ptr->i64', nonce],
                                op,
                                hdr_len,
                                ['+', sp, hdr_len],
                                pt_len,
                                ['+', op, hdr_len],
                                ['+', sp, ['+', hdr_len, pt_len]],
                                1
                            ]
                        ]
                    ],
                    ['set!', aead_ran, 1]
                ],
                [impl, [wasm32, [progn]], [portable, ['set!', mc, ['$x6', ['sym-addr', "rt_multicore_active"], 0]]]],
                [
                    'if',
                    ['and', ['!=', cep, 0], ['or', ['!=', cmode, 2], ['!=', mc, 0]]],
                    [
                        'if',
                        ['and', ['==', cmode, 1], ['==', aead_ran, 0]],
                        ['call-void', "rt_w1d_sslot_gcm_abort", cep],
                        ['call-void', "rt_w1d_sslot_gcm_release", cep, cmode]
                    ]
                ],
                ['if', ['==', basep, ['ptr->i64', rawbuf]], ['call-void', "rt_w1d_aead_zero_buf", rawbuf, 96]],
                ['store-rel', i64, nonce, 0, 0],
                ['store-rel', i64, nonce, 8, 0],
                ['store-rel', i64, mask, 0, 0],
                ['store-rel', i64, mask, 8, 0],
                [
                    '$x11',
                    ['==', ok, 1],
                    [store, i64, ['i64->ptr', ['+', op, ['-', pkt_len, 16]]], 0, full_pn],
                    [store, i32, ['i64->ptr', ['+', op, ['-', pkt_len, 8]]], 0, [trunc, i32, hdr_len]],
                    [store, i32, ['i64->ptr', ['+', op, ['-', pkt_len, 4]]], 0, [trunc, i32, pt_len]],
                    [ret, 1]
                ],
                ['call-void', "rt_w1d_sslot_zero_bytes", optr, pkt_len],
                [ret, 0]
            ]
        ]
    ]]]].

%% Zero-allocation QUIC v1 packet open builtin entrypoints (`secret-slot-quic-1rtt-open-into`).
% local
xa_air_rt_w1d_sslot_quic_open_into() ->
    [
        [
            routine,
            "rt_w1d_sslot_quic_open_into",
            [
                [affine, i64],
                [dst, val],
                [suitev, val],
                [hv, val],
                [largestv, val],
                [pnoffv, val],
                [pkt, val],
                [pktlenv, val]
            ],
            '->',
            [val],
            [
                '$x9',
                [
                    dw,
                    ['val->i64', dst],
                    sw,
                    ['val->i64', pkt],
                    ws,
                    ['val->i64', suitev],
                    wh,
                    ['val->i64', hv],
                    wo,
                    ['val->i64', pnoffv],
                    wl,
                    ['val->i64', pktlenv]
                ],
                ['$x16', ['!=', ['and', dw, 7], 5], "rt_w1d_err_not_u8v_val", dw],
                ['$x16', ['!=', ['and', ['$x6', dw, -5], 248], 248], "rt_w1d_err_not_u8v_val", dw],
                ['$x16', ['!=', ['and', sw, 7], 5], "rt_w1d_err_not_u8v_val", sw],
                ['$x16', ['!=', ['and', ['$x6', sw, -5], 248], 248], "rt_w1d_err_not_u8v_val", sw],
                [
                    '$x11',
                    ['!=', ['and', ['or', ['or', ws, wh], ['or', wo, wl]], 7], 0],
                    ['call-void', "rt_err_not_num"],
                    [ret, [nil]]
                ],
                [
                    '$x8',
                    [
                        largest,
                        [call, "rt_w1d_val_to_i64", largestv],
                        suite,
                        [sar, ws, 3],
                        h,
                        [sar, wh, 3],
                        pn_off,
                        [sar, wo, 3],
                        pkt_len,
                        [sar, wl, 3],
                        dlen,
                        ['$x6', dw, 3],
                        srclen,
                        ['$x6', sw, 3],
                        u32lim,
                        [shl, 1, 32]
                    ],
                    [
                        '$x11',
                        ['or', ['<', suite, 1], ['>', suite, 3], ['<', largest, -1], ['>=', largest, [shl, 1, 62]]],
                        ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]],
                        [ret, [nil]]
                    ],
                    [
                        '$x16',
                        ['or', ['<', pn_off, 1], ['<', pkt_len, 0], ['>', pkt_len, srclen], ['>', pkt_len, dlen]],
                        "rt_prim_oob_val"
                    ],
                    [
                        '$x11',
                        ['or', ['>=', pn_off, ['-', u32lim, 4]], ['>=', pkt_len, u32lim]],
                        ['call-void', "rt_fatal_str", [data, "rt_d_aead_too_long"]],
                        [ret, [nil]]
                    ],
                    [
                        '$x9',
                        [sb, ['tc-load', sandbox], reuse, 0, obj, 0, dobj, ['-', ['val->i64', dst], 5]],
                        [
                            '$x15',
                            [
                                'and',
                                ['!=', affine, 0],
                                ['!=', sb, 2],
                                [
                                    'or',
                                    [
                                        'and',
                                        ['==', ['tc-load', 'arena-base'], 0],
                                        ['and', ['u>=', dobj, ['tc-load', 'nursery-start']], ['u<', dobj, ['tc-load', 'nursery-end']]]
                                    ],
                                    ['==', [call, "rt_w1d_vec_writable", dobj], 1]
                                ]
                            ],
                            reuse,
                            1
                        ],
                        [
                            '$x11',
                            ['or', ['<', pkt_len, 21], ['>', pn_off, ['-', pkt_len, 20]]],
                            [
                                'if',
                                ['and', ['==', reuse, 1], ['>', pkt_len, 0]],
                                ['call-void', "rt_w1d_sslot_zero_bytes", ['i64->ptr', ['+', ['val->i64', dst], 11]], pkt_len]
                            ],
                            [ret, [nil]]
                        ],
                        [
                            'if',
                            ['==', sb, 2],
                            [
                                'call-void',
                                "rt_w1d_sb_charge",
                                ['+', ['+', 2, [shr, pkt_len, 4]], ['$x13', reuse, [shr, ['and', ['+', dlen, 23], -8], 6], 0]]
                            ]
                        ],
                        [
                            'if',
                            ['==', reuse, 1],
                            ['set!', obj, ['-', ['val->i64', dst], 5]],
                            [
                                '$x9',
                                [total, ['and', ['+', dlen, 23], -8]],
                                ['set!', obj, [call, "rt_alloc", total]],
                                [
                                    '$x9',
                                    [dsrc, ['-', ['val->i64', dst], 5]],
                                    [memcpy, ['i64->ptr', ['+', obj, 8]], ['i64->ptr', ['+', dsrc, 8]], ['-', total, 8]],
                                    [store, i64, ['i64->ptr', obj], 0, ['and', ['$x6', dsrc, 0], -5]]
                                ]
                            ]
                        ],
                        [
                            'let*',
                            [
                                [res, val, ['i64->val', ['or', obj, 5]]],
                                [
                                    '$x2',
                                    sp,
                                    ['+', ['val->i64', pkt], 11],
                                    op,
                                    ['+', ['val->i64', res], 11],
                                    rc,
                                    [call, "rt_w1d_sslot_quic_open_exec", suite, h, largest, pn_off, sp, op, pkt_len]
                                ]
                            ],
                            ['$x11', ['<', rc, 0], ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]], [ret, [nil]]],
                            ['$x14', ['==', rc, 1], res],
                            [ret, [nil]]
                        ]
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_b_secret_slot_quic_1rtt_open_into",
            [[dst, val], [suite, val], [h, val], [largest, val], [pnoff, val], [pkt, val], [pktlen, val]],
            val,
            [tailcall, "rt_w1d_sslot_quic_open_into", 0, dst, suite, h, largest, pnoff, pkt, pktlen]
        ],
        [
            routine,
            "rt_fbip_secret_slot_quic_1rtt_open_into",
            [[dst, val], [suite, val], [h, val], [largest, val], [pnoff, val], [pkt, val], [pktlen, val]],
            val,
            [tailcall, "rt_w1d_sslot_quic_open_into", 1, dst, suite, h, largest, pnoff, pkt, pktlen]
        ]
    ].

%% Pre-expanded HW AES-GCM cache-HIT dispatcher + fast SecretSlot AES-128/256-ECB raw and string builtins.
% local
xa_air_rt_w1d_sslot_ecb_routines() ->
    [
        [
            routine,
            "rt_w1d_aes_gcm_hw_cached",
            [[ctx, ptr], ['$x7', alg, cmode, plen]],
            '->',
            [i64],
            [attrs, noguard, 'no-tc'],
            [
                impl,
                [
                    'x86-64',
                    [
                        'if',
                        ['and', ['==', cmode, 2], ['<', plen, 256]],
                        [
                            'if',
                            ['==', alg, 1],
                            [ret, [call, "rt_aead_aes128_gcm_fast_hw", ['ptr->i64', ctx]]],
                            [ret, [call, "rt_aead_aes256_gcm_fast_hw", ['ptr->i64', ctx]]]
                        ]
                    ]
                ],
                [portable, [progn]]
            ],
            [
                'if',
                ['==', alg, 1],
                [ret, [call, "rt_aead_aes128_gcm_hw", ['ptr->i64', ctx]]],
                [ret, [call, "rt_aead_aes256_gcm_hw", ['ptr->i64', ctx]]]
            ]
        ],
        [
            routine,
            "rt_w1d_sslot_ecb_exec_slow",
            [['$x7', alg, h, fl, bp, op]],
            '->',
            [i64],
            [attrs, noguard, noinline],
            [
                'let',
                [
                    ['$x2', wantk, ['if', ['==', alg, 5], 16, 32], nr, ['if', ['==', alg, 5], 10, 14]],
                    [kbuf, ptr, [alloca, 96]],
                    [info, ptr, [alloca, 16]],
                    [c5, i64, 0]
                ],
                [impl, ['x86-64', ['set!', c5, 1]], [aarch64, ['set!', c5, 1]], [portable, ['set!', c5, 0]]],
                [
                    'if',
                    ['and', ['!=', ['and', fl, 2], 0], ['!=', c5, 0]],
                    [
                        '$x9',
                        [klen, [call, "rt_w1d_sslot_gcm_acquire", h, alg, fl, kbuf, info]],
                        ['$x11', ['!=', klen, wantk], ['call-void', "rt_w1d_aead_zero_buf", kbuf, 96], [ret, -1]],
                        [
                            'let',
                            [
                                ['$x2', cep, [load, i64, info, 0], cmode, [load, i64, info, 8]],
                                [ctx, ptr, [alloca, 40]],
                                [mc, i64, 0]
                            ],
                            ['$x3', ctx, 0, ['ptr->i64', kbuf], 8, bp, 16, op, 24, cep, 32, cmode],
                            [
                                'if',
                                ['==', alg, 5],
                                [call, "rt_aead_aes128_ecb_hw", ['ptr->i64', ctx]],
                                [call, "rt_aead_aes256_ecb_hw", ['ptr->i64', ctx]]
                            ],
                            [impl, [wasm32, [progn]], [portable, ['set!', mc, ['$x6', ['sym-addr', "rt_multicore_active"], 0]]]],
                            [
                                'if',
                                ['and', ['!=', cep, 0], ['or', ['!=', cmode, 2], ['!=', mc, 0]]],
                                ['call-void', "rt_w1d_sslot_gcm_release", cep, cmode]
                            ],
                            ['if', ['!=', cmode, 2], ['call-void', "rt_w1d_aead_zero_buf", kbuf, 32]],
                            [ret, 1]
                        ]
                    ]
                ],
                [
                    '$x9',
                    [kp, [call, "rt_w1d_sslot_borrow", h, wantk, kbuf]],
                    ['$x14', ['==', kp, 0], -1],
                    [
                        '$x12',
                        ['and', fl, 2],
                        [
                            'let',
                            [[ctx, ptr, [alloca, 40]]],
                            ['$x3', ctx, 0, kp, 8, bp, 16, op, 24, 0, 32, 0],
                            [
                                'if',
                                ['==', alg, 5],
                                [call, "rt_aead_aes128_ecb_hw", ['ptr->i64', ctx]],
                                [call, "rt_aead_aes256_ecb_hw", ['ptr->i64', ctx]]
                            ]
                        ],
                        [
                            progn,
                            ['call-void', "rt_w1d_aes_ecb_enc_sw_run", kp, nr, bp, op],
                            ['call-void', "rt_w1d_aes_scrub_stack"]
                        ]
                    ],
                    ['if', ['==', kp, ['ptr->i64', kbuf]], ['call-void', "rt_w1d_aead_zero_buf", kbuf, 32]],
                    [ret, 1]
                ]
            ]
        ],
        [
            routine,
            "rt_w1d_sslot_ecb_exec",
            [['$x7', alg, h, bp, op, olen]],
            i64,
            ['$x14', ['<=', h, 0], -1],
            [
                '$x8',
                [
                    f0,
                    ['load-acq', i64, ['i64->ptr', ['val->i64', [data, "rt_d_aead_hw_flags"]]], 0],
                    fl,
                    ['$x12', f0, f0, [call, "rt_w1d_aead_hw_flags"]],
                    fast_arch,
                    0,
                    mc,
                    1
                ],
                [
                    impl,
                    ['x86-64', ['set!', fast_arch, 1]],
                    [aarch64, ['set!', fast_arch, 1]],
                    [portable, ['set!', fast_arch, 0]]
                ],
                [impl, [wasm32, [progn]], [portable, ['set!', mc, ['$x6', ['sym-addr', "rt_multicore_active"], 0]]]],
                [
                    'if',
                    ['and', ['!=', fast_arch, 0], ['==', mc, 0], ['!=', ['and', fl, 2], 0]],
                    [
                        'let*',
                        [
                            [hdr, ptr, ['i64->ptr', [call, "rt_w1d_sslot_hdr"]]],
                            ['$x2', ctbl, ['load-acq', i64, hdr, 32], tbl, ['load-acq', i64, hdr, 8]]
                        ],
                        [
                            'if',
                            ['and', ['!=', ctbl, 0], ['!=', tbl, 0]],
                            [
                                '$x9',
                                [sh, 0],
                                [
                                    impl,
                                    [wasm32, [progn]],
                                    [
                                        portable,
                                        ['$x9', [b, ['tc-load', base]], ['set!', sh, ['and', ['+', [shr, b, 14], [shr, b, 18]], 15]]]
                                    ]
                                ],
                                [
                                    'let*',
                                    [
                                        [ep, i64, ['+', ['+', ctbl, [shl, sh, 15]], [shl, ['and', ['+', h, alg], 15], 11]]],
                                        [e, ptr, ['i64->ptr', ep]]
                                    ],
                                    [
                                        'if',
                                        [
                                            'and',
                                            ['==', [load, i64, e, 0], h],
                                            ['==', [load, i64, e, 8], alg],
                                            ['==', [load, i64, e, 24], fl],
                                            ['==', [load, i64, e, 16], 2]
                                        ],
                                        [
                                            'let',
                                            [[sp, ptr, ['i64->ptr', ['+', tbl, [shl, ['and', h, 4095], 7]]]]],
                                            [
                                                'if',
                                                ['==', [load, i64, sp, 0], [shr, h, 12]],
                                                [
                                                    'let',
                                                    [[ctx, ptr, [alloca, 40]]],
                                                    ['$x3', ctx, 0, 0, 8, bp, 16, op, 24, ep, 32, ['if', ['==', olen, 5], 6, 2]],
                                                    [
                                                        'if',
                                                        ['==', alg, 5],
                                                        [call, "rt_aead_aes128_ecb_hw", ['ptr->i64', ctx]],
                                                        [call, "rt_aead_aes256_ecb_hw", ['ptr->i64', ctx]]
                                                    ],
                                                    [ret, 1]
                                                ],
                                                [ret, -1]
                                            ]
                                        ]
                                    ]
                                ]
                            ]
                        ]
                    ]
                ],
                [
                    'if',
                    ['==', olen, 16],
                    [tailcall, "rt_w1d_sslot_ecb_exec_slow", alg, h, fl, bp, op],
                    [
                        'let*',
                        [
                            [tmp, ptr, [alloca, 16]],
                            [rc, i64, [call, "rt_w1d_sslot_ecb_exec_slow", alg, h, fl, bp, ['ptr->i64', tmp]]]
                        ],
                        ['$x11', ['<', rc, 0], ['call-void', "rt_w1d_aead_zero_buf", tmp, 16], [ret, -1]],
                        [store, i32, ['i64->ptr', op], 0, [load, i32, tmp, 0]],
                        [store, i8, ['i64->ptr', op], 4, [load, i8, tmp, 4]],
                        ['call-void', "rt_w1d_aead_zero_buf", tmp, 16],
                        [ret, 1]
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_w1d_sslot_ecb_str_slow",
            [['$x7', alg, h], [blk, val]],
            '->',
            [val],
            [attrs, noguard, noinline],
            ['if', ['==', ['tc-load', sandbox], 2], ['call-void', "rt_w1d_sb_charge", 4]],
            [
                'let*',
                [
                    [out, val, [call, "rt_str_alloc", 16]],
                    [
                        rc,
                        i64,
                        [
                            call,
                            "rt_w1d_sslot_ecb_exec",
                            alg,
                            h,
                            ['+', ['-', ['val->i64', blk], 2], 16],
                            ['+', ['-', ['val->i64', out], 2], 16],
                            16
                        ]
                    ]
                ],
                ['$x11', ['<', rc, 0], ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]], [ret, [nil]]],
                [ret, out]
            ]
        ],
        [
            routine,
            "rt_w1d_sslot_ecb_str",
            [[alg, i64], [hv, val], [blk, val]],
            val,
            [
                '$x9',
                [wh, ['val->i64', hv], wb, ['val->i64', blk]],
                ['$x11', ['!=', ['and', wh, 7], 0], ['call-void', "rt_err_not_num"], [ret, [nil]]],
                ['$x11', ['!=', ['and', wb, 7], 2], ['call-void', "rt_err_not_str"], [ret, [nil]]],
                [
                    '$x11',
                    ['!=', ['$x6', ['-', wb, 2], 8], 16],
                    ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]],
                    [ret, [nil]]
                ],
                [
                    '$x8',
                    [h, [sar, wh, 3], hp0, ['hp-get'], lim, ['hl-get'], nxt, ['+', hp0, 40]],
                    [
                        '$x16',
                        [
                            'or',
                            ['==', ['tc-load', sandbox], 2],
                            ['!=', ['tc-load', 'arena-depth'], 0],
                            ['u<', nxt, hp0],
                            ['u>', nxt, lim]
                        ],
                        "rt_w1d_sslot_ecb_str_slow",
                        alg,
                        h,
                        blk
                    ],
                    ['hp-set', nxt],
                    [
                        'let',
                        [[op, ptr, ['i64->ptr', hp0]]],
                        ['$x3', op, 0, 10256, 8, 16, 32, 0],
                        [
                            '$x11',
                            ['<', [call, "rt_w1d_sslot_ecb_exec", alg, h, ['+', ['-', wb, 2], 16], ['+', hp0, 16], 16], 0],
                            ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]],
                            [ret, [nil]]
                        ],
                        [ret, ['i64->val', ['or', hp0, 2]]]
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_b_secret_slot_aes256_ecb",
            [[hv, val], [blk, val]],
            val,
            [tailcall, "rt_w1d_sslot_ecb_str", 6, hv, blk]
        ]
    ].

%% Zero-allocation FBIP `!u8-vec` SecretSlot ECB/HP & word builtins (`secret-slot-aes{128,256}-ecb-into`, `-ecb-u64`, `-hp-mask5`).
% local
xa_air_rt_w1d_sslot_ecb_into_routines() ->
    [
        [
            routine,
            "rt_w1d_sslot_ecb_into",
            [['$x7', affine, alg], [dst, val], [hv, val], [src, val], [olenv, val]],
            val,
            [
                '$x9',
                [dw, ['val->i64', dst], sw, ['val->i64', src], wh, ['val->i64', hv], wo, ['val->i64', olenv]],
                [
                    '$x16',
                    ['or', ['!=', ['and', dw, 7], 5], ['!=', ['and', ['$x6', dw, -5], 248], 248]],
                    "rt_w1d_err_not_u8v_val",
                    dw
                ],
                [
                    '$x16',
                    ['or', ['!=', ['and', sw, 7], 5], ['!=', ['and', ['$x6', sw, -5], 248], 248]],
                    "rt_w1d_err_not_u8v_val",
                    sw
                ],
                ['$x11', ['!=', ['and', ['or', wh, wo], 7], 0], ['call-void', "rt_err_not_num"], [ret, [nil]]],
                [
                    '$x9',
                    [h, [sar, wh, 3], olen, [sar, wo, 3], dlen, ['$x6', dw, 3], slen, ['$x6', sw, 3]],
                    [
                        '$x11',
                        ['and', ['!=', olen, 5], ['!=', olen, 16]],
                        ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]],
                        [ret, [nil]]
                    ],
                    ['$x16', ['or', ['<', slen, 16], ['<', dlen, olen]], "rt_prim_oob_val"],
                    [
                        '$x9',
                        [sb, ['tc-load', sandbox], reuse, 0, obj, 0, dobj, ['-', ['val->i64', dst], 5]],
                        [
                            '$x15',
                            [
                                'and',
                                ['!=', affine, 0],
                                ['!=', sb, 2],
                                [
                                    'or',
                                    [
                                        'and',
                                        ['==', ['tc-load', 'arena-base'], 0],
                                        ['and', ['u>=', dobj, ['tc-load', 'nursery-start']], ['u<', dobj, ['tc-load', 'nursery-end']]]
                                    ],
                                    ['==', [call, "rt_w1d_vec_writable", dobj], 1]
                                ]
                            ],
                            reuse,
                            1
                        ],
                        [
                            'if',
                            ['==', sb, 2],
                            [
                                'call-void',
                                "rt_w1d_sb_charge",
                                ['+', 4, ['$x13', reuse, [shr, ['and', ['+', dlen, 23], -8], 6], 0]]
                            ]
                        ],
                        [
                            'if',
                            ['==', reuse, 1],
                            ['set!', obj, ['-', ['val->i64', dst], 5]],
                            [
                                '$x9',
                                [total, ['and', ['+', dlen, 23], -8]],
                                ['set!', obj, [call, "rt_alloc", total]],
                                [
                                    '$x9',
                                    [dsrc, ['-', ['val->i64', dst], 5]],
                                    [memcpy, ['i64->ptr', ['+', obj, 8]], ['i64->ptr', ['+', dsrc, 8]], ['-', total, 8]],
                                    [store, i64, ['i64->ptr', obj], 0, ['and', ['$x6', dsrc, 0], -5]]
                                ]
                            ]
                        ],
                        [
                            'let',
                            [[res, val, ['i64->val', ['or', obj, 5]]]],
                            [
                                '$x11',
                                [
                                    '<',
                                    [
                                        call,
                                        "rt_w1d_sslot_ecb_exec",
                                        alg,
                                        h,
                                        ['+', ['val->i64', src], 11],
                                        ['+', ['val->i64', res], 11],
                                        olen
                                    ],
                                    0
                                ],
                                ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]],
                                [ret, [nil]]
                            ],
                            [ret, res]
                        ]
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_b_secret_slot_aes128_ecb_into",
            [[dst, val], [h, val], [src, val], [olen, val]],
            val,
            [tailcall, "rt_w1d_sslot_ecb_into", 0, 5, dst, h, src, olen]
        ],
        [
            routine,
            "rt_fbip_secret_slot_aes128_ecb_into",
            [[dst, val], [h, val], [src, val], [olen, val]],
            val,
            [tailcall, "rt_w1d_sslot_ecb_into", 1, 5, dst, h, src, olen]
        ],
        [
            routine,
            "rt_b_secret_slot_aes256_ecb_into",
            [[dst, val], [h, val], [src, val], [olen, val]],
            val,
            [tailcall, "rt_w1d_sslot_ecb_into", 0, 6, dst, h, src, olen]
        ],
        [
            routine,
            "rt_fbip_secret_slot_aes256_ecb_into",
            [[dst, val], [h, val], [src, val], [olen, val]],
            val,
            [tailcall, "rt_w1d_sslot_ecb_into", 1, 6, dst, h, src, olen]
        ],
        [
            routine,
            "rt_w1d_sslot_ecb_word",
            [[mask5, i64], [hv, val], [src, val], [offv, val]],
            val,
            [
                '$x9',
                [wh, ['val->i64', hv], ws, ['val->i64', src], wo, ['val->i64', offv]],
                ['$x11', ['!=', ['and', ['or', wh, wo], 7], 0], ['call-void', "rt_err_not_num"], [ret, [nil]]],
                [
                    '$x9',
                    [tag, ['and', ws, 7], slen, 0, sbase, 0],
                    [
                        'if',
                        ['==', tag, 2],
                        [progn, ['$x10', slen, ['$x6', ['-', ws, 2], 8], sbase, ['+', ['-', ws, 2], 16]]],
                        [
                            'if',
                            ['and', ['==', tag, 5], ['==', ['and', ['$x6', ws, -5], 248], 248]],
                            [progn, ['$x10', slen, ['$x6', ws, 3], sbase, ['+', ws, 11]]],
                            [progn, ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]], [ret, [nil]]]
                        ]
                    ],
                    [
                        '$x9',
                        [h, [sar, wh, 3], off, [sar, wo, 3]],
                        ['$x16', ['or', ['<', off, 0], ['<', slen, 16], ['>', off, ['-', slen, 16]]], "rt_prim_oob_val"],
                        ['if', ['==', ['tc-load', sandbox], 2], ['call-void', "rt_w1d_sb_charge", 4]],
                        [
                            'let',
                            [[out16, ptr, [alloca, 16]]],
                            ['$x3', out16, 0, 0, 8, 0],
                            [
                                '$x9',
                                [
                                    rc,
                                    [
                                        call,
                                        "rt_w1d_sslot_ecb_exec",
                                        5,
                                        h,
                                        ['+', sbase, off],
                                        ['ptr->i64', out16],
                                        ['$x12', mask5, 5, 16]
                                    ],
                                    w,
                                    [load, i64, out16, 0]
                                ],
                                ['store-rel', i64, out16, 0, 0],
                                ['store-rel', i64, out16, 8, 0],
                                [fence],
                                ['$x11', ['<', rc, 0], ['call-void', "rt_fatal_str", [data, "rt_d_sslot_bad"]], [ret, [nil]]],
                                [
                                    '$x12',
                                    mask5,
                                    [ret, ['fix-word', [shl, ['and', w, 1099511627775], 3]]],
                                    [tailcall, "rt_w1d_u64_to_val", w]
                                ]
                            ]
                        ]
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_b_secret_slot_aes128_ecb_u64",
            [[hv, val], [src, val], [offv, val]],
            val,
            [tailcall, "rt_w1d_sslot_ecb_word", 0, hv, src, offv]
        ],
        [
            routine,
            "rt_b_secret_slot_aes128_hp_mask5",
            [[hv, val], [src, val], [offv, val]],
            val,
            [tailcall, "rt_w1d_sslot_ecb_word", 1, hv, src, offv]
        ]
    ].

%% Native fast stack-only HKDF-SHA256 expand and TLS 1.3 HKDF-Expand-Label string builtins.
% local
xa_air_rt_w1d_hkdf_builtins() ->
    [
        [
            routine,
            "rt_w1d_hkdf_expand_slow",
            [[prk, val], [info, val], [olen, i64]],
            '->',
            [val],
            [attrs, noguard, noinline],
            [
                'if',
                ['==', ['tc-load', sandbox], 2],
                [
                    '$x8',
                    [p0, ['$x6', ['-', ['val->i64', prk], 2], 8], i0, ['$x6', ['-', ['val->i64', info], 2], 8]],
                    [
                        'call-void',
                        "rt_w1d_sb_charge",
                        [
                            '+',
                            2,
                            [shr, ['+', ['if', ['>', p0, 64], p0, 0], ['*', [shr, ['+', olen, 31], 5], ['+', i0, 64]]], 6]
                        ]
                    ]
                ]
            ],
            [
                'let*',
                [
                    [out, val, [call, "rt_str_alloc", olen]],
                    ['$x2', pk, ['-', ['val->i64', prk], 2], ik, ['-', ['val->i64', info], 2]]
                ],
                [
                    '$x11',
                    [
                        '<',
                        [
                            call,
                            "rt_zc_hkdf_sha256_expand_raw",
                            ['+', pk, 16],
                            ['$x6', pk, 8],
                            ['+', ik, 16],
                            ['$x6', ik, 8],
                            ['+', ['-', ['val->i64', out], 2], 16],
                            olen
                        ],
                        0
                    ],
                    ['call-void', "rt_fatal_str", [data, "rt_d_hkdf_bad_arg"]],
                    [ret, [nil]]
                ],
                [ret, out]
            ]
        ],
        [
            routine,
            "rt_b_bytes_hkdf_sha256_expand",
            [[prk, val], [info, val], [olenv, val]],
            val,
            [
                '$x9',
                [wp, ['val->i64', prk], wi, ['val->i64', info], wo, ['val->i64', olenv]],
                ['$x16', ['or', ['!=', ['and', wp, 7], 2], ['!=', ['and', wi, 7], 2]], "rt_w1d_err_not_str_val"],
                ['$x11', ['!=', ['and', wo, 7], 0], ['call-void', "rt_err_not_num"], [ret, [nil]]],
                [
                    '$x9',
                    [olen, [sar, wo, 3]],
                    [
                        '$x11',
                        ['or', ['<', olen, 0], ['>', olen, 8160]],
                        ['call-void', "rt_fatal_str", [data, "rt_d_hkdf_bad_arg"]],
                        [ret, [nil]]
                    ],
                    [
                        '$x8',
                        [total, ['and', ['+', olen, 24], -8], hp0, ['hp-get'], nxt, ['+', hp0, total]],
                        [
                            '$x16',
                            [
                                'or',
                                ['>', olen, 256],
                                ['==', ['tc-load', sandbox], 2],
                                ['!=', ['tc-load', 'arena-depth'], 0],
                                ['u<', nxt, hp0],
                                ['u>', nxt, ['hl-get']]
                            ],
                            "rt_w1d_hkdf_expand_slow",
                            prk,
                            info,
                            olen
                        ],
                        ['hp-set', nxt],
                        [
                            'let',
                            [[op, ptr, ['i64->ptr', hp0]], ['$x2', pk, ['-', wp, 2], ik, ['-', wi, 2]]],
                            ['$x3', op, 0, ['or', [shl, total, 8], 16], 8, olen, ['-', total, 8], 0],
                            [
                                '$x11',
                                [
                                    '<',
                                    [
                                        call,
                                        "rt_zc_hkdf_sha256_expand_raw",
                                        ['+', pk, 16],
                                        ['$x6', pk, 8],
                                        ['+', ik, 16],
                                        ['$x6', ik, 8],
                                        ['+', hp0, 16],
                                        olen
                                    ],
                                    0
                                ],
                                ['call-void', "rt_fatal_str", [data, "rt_d_hkdf_bad_arg"]],
                                [ret, [nil]]
                            ],
                            [ret, ['i64->val', ['or', hp0, 2]]]
                        ]
                    ]
                ]
            ]
        ],
        [
            routine,
            "rt_w1d_hkdf_expand_label_slow",
            [[sec, val], [lbl, val], [ctx, val], [olen, i64]],
            '->',
            [val],
            [attrs, noguard, noinline],
            [
                'if',
                ['==', ['tc-load', sandbox], 2],
                [
                    '$x8',
                    [
                        s0,
                        ['$x6', ['-', ['val->i64', sec], 2], 8],
                        l0,
                        ['$x6', ['-', ['val->i64', lbl], 2], 8],
                        c0,
                        ['$x6', ['-', ['val->i64', ctx], 2], 8]
                    ],
                    [
                        'call-void',
                        "rt_w1d_sb_charge",
                        [
                            '+',
                            3,
                            [
                                shr,
                                ['+', ['if', ['>', s0, 64], s0, 0], ['*', [shr, ['+', olen, 31], 5], ['+', ['+', l0, c0], 74]]],
                                6
                            ]
                        ]
                    ]
                ]
            ],
            [
                'let*',
                [
                    [out, val, [call, "rt_str_alloc", olen]],
                    [args, ptr, [alloca, 64]],
                    [
                        '$x2',
                        sk,
                        ['-', ['val->i64', sec], 2],
                        lk,
                        ['-', ['val->i64', lbl], 2],
                        ck,
                        ['-', ['val->i64', ctx], 2]
                    ]
                ],
                [
                    '$x3',
                    args,
                    0,
                    ['+', sk, 16],
                    8,
                    ['$x6', sk, 8],
                    16,
                    ['+', lk, 16],
                    24,
                    ['$x6', lk, 8],
                    32,
                    ['+', ck, 16],
                    40,
                    ['$x6', ck, 8],
                    48,
                    ['+', ['-', ['val->i64', out], 2], 16],
                    56,
                    olen
                ],
                [
                    '$x11',
                    ['<', [call, "rt_zc_hkdf_sha256_expand_label_raw", args], 0],
                    ['call-void', "rt_fatal_str", [data, "rt_d_hkdf_bad_arg"]],
                    [ret, [nil]]
                ],
                [ret, out]
            ]
        ],
        [
            routine,
            "rt_b_bytes_hkdf_sha256_expand_label",
            [[sec, val], [lbl, val], [ctx, val], [olenv, val]],
            val,
            [
                '$x9',
                [ws, ['val->i64', sec], wl, ['val->i64', lbl], wc, ['val->i64', ctx], wo, ['val->i64', olenv]],
                [
                    '$x16',
                    ['or', ['!=', ['and', ws, 7], 2], ['or', ['!=', ['and', wl, 7], 2], ['!=', ['and', wc, 7], 2]]],
                    "rt_w1d_err_not_str_val"
                ],
                ['$x11', ['!=', ['and', wo, 7], 0], ['call-void', "rt_err_not_num"], [ret, [nil]]],
                [
                    '$x8',
                    [
                        olen,
                        [sar, wo, 3],
                        sk,
                        ['-', ws, 2],
                        lk,
                        ['-', wl, 2],
                        ck,
                        ['-', wc, 2],
                        llen,
                        ['$x6', lk, 8],
                        clen,
                        ['$x6', ck, 8]
                    ],
                    [
                        '$x11',
                        ['or', ['<', olen, 0], ['>', olen, 8160], ['<', llen, 1], ['>', llen, 249], ['>', clen, 255]],
                        ['call-void', "rt_fatal_str", [data, "rt_d_hkdf_bad_arg"]],
                        [ret, [nil]]
                    ],
                    [
                        '$x8',
                        [total, ['and', ['+', olen, 24], -8], hp0, ['hp-get'], nxt, ['+', hp0, total]],
                        [
                            '$x16',
                            [
                                'or',
                                ['>', olen, 256],
                                ['==', ['tc-load', sandbox], 2],
                                ['!=', ['tc-load', 'arena-depth'], 0],
                                ['u<', nxt, hp0],
                                ['u>', nxt, ['hl-get']]
                            ],
                            "rt_w1d_hkdf_expand_label_slow",
                            sec,
                            lbl,
                            ctx,
                            olen
                        ],
                        ['hp-set', nxt],
                        [
                            'let',
                            [[op, ptr, ['i64->ptr', hp0]], [args, ptr, [alloca, 64]]],
                            ['$x3', op, 0, ['or', [shl, total, 8], 16], 8, olen, ['-', total, 8], 0],
                            [
                                '$x3',
                                args,
                                0,
                                ['+', sk, 16],
                                8,
                                ['$x6', sk, 8],
                                16,
                                ['+', lk, 16],
                                24,
                                llen,
                                32,
                                ['+', ck, 16],
                                40,
                                clen,
                                48,
                                ['+', hp0, 16],
                                56,
                                olen
                            ],
                            [
                                '$x11',
                                ['<', [call, "rt_zc_hkdf_sha256_expand_label_raw", args], 0],
                                ['call-void', "rt_fatal_str", [data, "rt_d_hkdf_bad_arg"]],
                                [ret, [nil]]
                            ],
                            [ret, ['i64->val', ['or', hp0, 2]]]
                        ]
                    ]
                ]
            ]
        ]
    ].

%% Constant-time keyed HMAC-SHA384 midstate builtins (`bytes-hmac-sha384-init`, `bytes-hmac-sha384-mac`), parsed
%% from a compact source string for zero static .bss growth. Uses AVX-512VL / BMI2 / ARMv8.2 SHA-512 leaves + SW fallback.
%% Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
% local
xa_air_rt_w1d_hmac384_routines_0() ->
    [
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
    ].

%% Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
% local
xa_air_rt_w1d_hmac384_routines_1() ->
    [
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
    ].

%% Unpack and parse `xa-air-rt-w1d-hmac384-routines` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
% local
xa_air_rt_w1d_hmac384_routines() ->
    xa_air_rt_w1d_parse7(xa_append_fast(xa_air_rt_w1d_hmac384_routines_0(), xa_air_rt_w1d_hmac384_routines_1())).

%% Unexpanded compact keyed HMAC-SHA256, HMAC-SHA384, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list.
% local
xa_air_rt_w1d_hmac_raw() ->
    xa_air_rt_w1d_concat(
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
    ).

%% Complete keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (eagerly expanded).
xa_air_rt_w1d_hmac_routines() ->
    xa_air_rt_w1n_expand_list(xa_air_rt_w1d_hmac_raw(), nil, xa_air_rt_w1n_stmpl(), nil).

%% Lazy keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (expanded on demand).
xa_air_rt_w1d_hmac_routines_lazy() ->
    xa_air_rt_w1n_lazy_list(xa_air_rt_w1d_hmac_raw(), w2p, nil, nil).

