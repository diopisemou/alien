// [Alien pure view (cpp) | 24 fns, 0 structs | 0 effectful]

#include <any>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

// Alien C++20 lightweight runtime declarations
struct AlSym {
  std::string name;
  bool operator==(const AlSym&) const = default;
};
template <> struct std::hash<AlSym> {
  std::size_t operator()(const AlSym& s) const noexcept { return std::hash<std::string>{}(s.name); }
};

struct AlVal {
  enum class Kind : uint8_t { Nil, Bool, Int, F64, Str, Sym, Other } kind = Kind::Nil;
  int64_t iv = 0;
  double fv = 0.0;
  std::string sv{};
  std::any ov{};
  AlVal() = default;
  AlVal(std::nullptr_t) : kind(Kind::Nil) {}
  AlVal(bool b) : kind(b ? Kind::Bool : Kind::Nil), iv(b ? 1 : 0) {}
  template <typename T, std::enable_if_t<std::is_integral_v<std::decay_t<T>> && !std::is_same_v<std::decay_t<T>, bool>, int> = 0>
  AlVal(T x) : kind(Kind::Int), iv(static_cast<int64_t>(x)) {}
  template <typename T, std::enable_if_t<std::is_floating_point_v<std::decay_t<T>>, int> = 0>
  AlVal(T x) : kind(Kind::F64), fv(static_cast<double>(x)) {}
  AlVal(std::string s) : kind(Kind::Str), sv(std::move(s)) {}
  AlVal(const char* s) : kind(s ? Kind::Str : Kind::Nil), sv(s ? s : "") {}
  AlVal(const AlVal&) = default;
  AlVal(AlVal&&) = default;
  AlVal& operator=(const AlVal&) = default;
  AlVal& operator=(AlVal&&) = default;
  template <typename T, std::enable_if_t<
    !std::is_same_v<std::decay_t<T>, AlVal> &&
    !std::is_same_v<std::decay_t<T>, std::nullptr_t> &&
    !std::is_same_v<std::decay_t<T>, bool> &&
    !std::is_integral_v<std::decay_t<T>> &&
    !std::is_floating_point_v<std::decay_t<T>> &&
    !std::is_same_v<std::decay_t<T>, std::string> &&
    !std::is_same_v<std::decay_t<T>, const char*> &&
    !std::is_same_v<std::decay_t<T>, char*>, int> = 0>
  AlVal(T&& x) : kind(Kind::Other) {
    if constexpr (requires { x.name; requires std::is_same_v<std::decay_t<decltype(x.name)>, std::string>; }) {
      kind = Kind::Sym; sv = x.name;
    } else if constexpr (requires { x.has_value(); *x; }) {
      if (x.has_value()) *this = AlVal(*x);
      else kind = Kind::Nil;
    } else if constexpr (std::is_copy_constructible_v<std::decay_t<T>>) { ov = std::forward<T>(x); }
    else { (void)x; }
  }
  bool is_null() const { return kind == Kind::Nil; }
  bool is_int() const { return kind == Kind::Int; }
  bool is_f64() const { return kind == Kind::F64; }
  bool is_str() const { return kind == Kind::Str; }
  bool is_sym() const { return kind == Kind::Sym; }
  explicit operator bool() const { return !is_null(); }
  operator int64_t() const { return kind == Kind::Int ? iv : (kind == Kind::F64 ? static_cast<int64_t>(fv) : 0); }
  explicit operator double() const { return kind == Kind::F64 ? fv : (kind == Kind::Int ? static_cast<double>(iv) : 0.0); }
  operator std::string() const { return sv; }
  operator AlSym() const { return AlSym{sv}; }
  template <typename T> operator std::vector<T>() const { if (const auto* p = std::any_cast<std::vector<T>>(&ov)) return *p; return {}; }
  template <typename K, typename V> operator std::unordered_map<K, V>() const { if (const auto* p = std::any_cast<std::unordered_map<K, V>>(&ov)) return *p; return {}; }
  template <typename A, typename B> operator std::pair<A, B>() const { if (const auto* p = std::any_cast<std::pair<A, B>>(&ov)) return *p; return {}; }
  template <typename... Ts> operator std::tuple<Ts...>() const { if (const auto* p = std::any_cast<std::tuple<Ts...>>(&ov)) return *p; return {}; }
  template <typename T> const T* try_as() const { return std::any_cast<T>(&ov); }
  template <typename... Args> AlVal operator()(Args&&...) const { return {}; }
  AlVal operator-() const {
    if (kind == Kind::Int) return AlVal(static_cast<int64_t>(0ULL - static_cast<uint64_t>(iv)));
    if (kind == Kind::F64) return AlVal(-fv);
    return {};
  }
  AlVal operator~() const { return kind == Kind::Int ? AlVal(~iv) : AlVal{}; }
  bool operator!() const { return is_null(); }
  template <typename T> static constexpr bool is_mix_v = std::is_arithmetic_v<std::decay_t<T>> || std::is_same_v<std::decay_t<T>, std::nullptr_t> || std::is_same_v<std::decay_t<T>, std::string> || std::is_same_v<std::decay_t<T>, const char*>;
  template <typename A, typename B> static constexpr bool is_mixed_pair_v = (std::is_same_v<std::decay_t<A>, AlVal> && is_mix_v<B>) || (is_mix_v<A> && std::is_same_v<std::decay_t<B>, AlVal>);
  friend AlVal operator+(const AlVal& a, const AlVal& b) {
    if (a.kind == Kind::Int && b.kind == Kind::Int) return AlVal(static_cast<int64_t>(static_cast<uint64_t>(a.iv) + static_cast<uint64_t>(b.iv)));
    if (a.kind == Kind::F64 && b.kind == Kind::F64) return AlVal(a.fv + b.fv);
    if ((a.kind == Kind::Int && b.kind == Kind::F64) || (a.kind == Kind::F64 && b.kind == Kind::Int)) throw std::domain_error("Alien arithmetic: cannot mix int and f64 (Alien raises a type error)");
    return {};
  }
  friend AlVal operator-(const AlVal& a, const AlVal& b) {
    if (a.kind == Kind::Int && b.kind == Kind::Int) return AlVal(static_cast<int64_t>(static_cast<uint64_t>(a.iv) - static_cast<uint64_t>(b.iv)));
    if (a.kind == Kind::F64 && b.kind == Kind::F64) return AlVal(a.fv - b.fv);
    if ((a.kind == Kind::Int && b.kind == Kind::F64) || (a.kind == Kind::F64 && b.kind == Kind::Int)) throw std::domain_error("Alien arithmetic: cannot mix int and f64 (Alien raises a type error)");
    return {};
  }
  friend AlVal operator*(const AlVal& a, const AlVal& b) {
    if (a.kind == Kind::Int && b.kind == Kind::Int) return AlVal(static_cast<int64_t>(static_cast<uint64_t>(a.iv) * static_cast<uint64_t>(b.iv)));
    if (a.kind == Kind::F64 && b.kind == Kind::F64) return AlVal(a.fv * b.fv);
    if ((a.kind == Kind::Int && b.kind == Kind::F64) || (a.kind == Kind::F64 && b.kind == Kind::Int)) throw std::domain_error("Alien arithmetic: cannot mix int and f64 (Alien raises a type error)");
    return {};
  }
  friend AlVal operator/(const AlVal& a, const AlVal& b) {
    if (a.kind == Kind::F64 && b.kind == Kind::F64) return AlVal(a.fv / b.fv);
    return {};
  }
  friend AlVal operator%(const AlVal&, const AlVal&) { return {}; }
  friend AlVal operator<<(const AlVal&, const AlVal&) { return {}; }
  friend AlVal operator>>(const AlVal&, const AlVal&) { return {}; }
  friend AlVal operator&(const AlVal& a, const AlVal& b) { return (a.kind == Kind::Int && b.kind == Kind::Int) ? AlVal(a.iv & b.iv) : AlVal{}; }
  friend AlVal operator|(const AlVal& a, const AlVal& b) { return (a.kind == Kind::Int && b.kind == Kind::Int) ? AlVal(a.iv | b.iv) : AlVal{}; }
  friend AlVal operator^(const AlVal& a, const AlVal& b) { return (a.kind == Kind::Int && b.kind == Kind::Int) ? AlVal(a.iv ^ b.iv) : AlVal{}; }
  friend bool operator==(const AlVal& a, const AlVal& b) {
    if (a.kind != b.kind) return false;
    switch (a.kind) {
      case Kind::Nil: return true;
      case Kind::Bool:
      case Kind::Int: return a.iv == b.iv;
      case Kind::F64: return a.fv == b.fv;
      case Kind::Str:
      case Kind::Sym: return a.sv == b.sv;
      default: return false;
    }
  }
  friend bool operator<(const AlVal& a, const AlVal& b) {
    if (a.kind == Kind::Int && b.kind == Kind::Int) return a.iv < b.iv;
    if (a.kind == Kind::F64 && b.kind == Kind::F64) return a.fv < b.fv;
    return false;
  }
  friend bool operator<=(const AlVal& a, const AlVal& b) {
    if (a.kind == Kind::Int && b.kind == Kind::Int) return a.iv <= b.iv;
    if (a.kind == Kind::F64 && b.kind == Kind::F64) return a.fv <= b.fv;
    return false;
  }
  friend bool operator>(const AlVal& a, const AlVal& b) { return b < a; }
  friend bool operator>=(const AlVal& a, const AlVal& b) { return b <= a; }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator+(const A& a, const B& b) { return AlVal(a) + AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator-(const A& a, const B& b) { return AlVal(a) - AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator*(const A& a, const B& b) { return AlVal(a) * AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator/(const A& a, const B& b) { return AlVal(a) / AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator%(const A& a, const B& b) { return AlVal(a) % AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator&(const A& a, const B& b) { return AlVal(a) & AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator|(const A& a, const B& b) { return AlVal(a) | AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend AlVal operator^(const A& a, const B& b) { return AlVal(a) ^ AlVal(b); }
  template <typename A, typename B, std::enable_if_t<std::is_same_v<std::decay_t<A>, AlVal> && is_mix_v<B>, int> = 0> friend bool operator==(const A& a, const B& b) { return a == AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend bool operator<(const A& a, const B& b) { return AlVal(a) < AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend bool operator<=(const A& a, const B& b) { return AlVal(a) <= AlVal(b); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend bool operator>(const A& a, const B& b) { return AlVal(b) < AlVal(a); }
  template <typename A, typename B, std::enable_if_t<is_mixed_pair_v<A, B>, int> = 0> friend bool operator>=(const A& a, const B& b) { return AlVal(b) <= AlVal(a); }
};
template <> struct std::hash<AlVal> {
  std::size_t operator()(const AlVal& v) const noexcept {
    return std::hash<int64_t>{}(v.iv) ^ std::hash<std::string>{}(v.sv);
  }
};

inline AlSym al_sym(std::string s) { return AlSym{std::move(s)}; }
template <typename... Args> inline AlVal sexp(Args&&...) { return {}; }
template <typename T> using al_list_decay_t = std::conditional_t<std::is_same_v<std::decay_t<T>, const char*>, std::string, std::decay_t<T>>;
template <typename... Args> struct al_list_elem { using type = void; };
template <typename T, typename... Rest> struct al_list_elem<T, Rest...> { using type = std::conditional_t<(std::is_same_v<al_list_decay_t<T>, al_list_decay_t<Rest>> && ...), al_list_decay_t<T>, void>; };
template <typename... Args> inline auto al_list(Args&&... xs) {  // same-typed elements build a real vector
  using E = typename al_list_elem<Args...>::type;
  if constexpr (std::is_void_v<E>) { ((void)xs, ...); return AlVal{}; }
  else return std::vector<E>{E(std::forward<Args>(xs))...};
}

/// Static error strings for invalid midstate/block arguments passed to HMAC-SHA256 and SHA-256 midstate builtins.
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_data() {
  return sexp(
    sexp(
      al_sym("data"),
      "rt_d_hmac_sha256_bad_st",
      "string",
      "bytes-hmac-sha256-mac: state must be 64 bytes\n"
    ),
    sexp(
      al_sym("data"),
      "rt_d_hmac_sha384_bad_st",
      "string",
      "bytes-hmac-sha384-mac: state must be 128 bytes\n"
    ),
    sexp(
      al_sym("data"),
      "rt_d_sha256_mid_bad_blk",
      "string",
      "bytes-sha256-midstate: input length must be a positive multiple of 64\n"
    ),
    sexp(
      al_sym("data"),
      "rt_d_sha256_mid_bad_arg",
      "string",
      "bytes-sha256-from-midstate: invalid state, prefix, or output length\n"
    ),
    sexp(
      al_sym("data"),
      "rt_d_sha256_slice_bad_arg",
      "string",
      "bytes-sha256-slice: invalid offset, length, or total size\n"
    ),
    sexp(
      al_sym("data"),
      "rt_d_cc_bad_key",
      "string",
      "bytes-chacha20: key must be 32 bytes\n"
    ),
    sexp(
      al_sym("data"),
      "rt_d_cc_bad_nonce",
      "string",
      "bytes-chacha20: nonce must be 12 bytes\n"
    ),
    sexp(
      al_sym("data"),
      "rt_d_cc_bad_ctr",
      "string",
      "bytes-chacha20: counter out of u32 range\n"
    ),
    sexp(al_sym("data"), "rt_d_cc_ctr_ovf", "string", "bytes-chacha20: counter overflow\n"),
    sexp(
      al_sym("data"),
      "rt_d_hkdf_bad_arg",
      "string",
      "bytes-hkdf-sha256: invalid label, context, or output length\n"
    )
  );
}

/// Precompute 64-byte opaque HMAC-SHA256 midstate `ipad_st[32] || opad_st[32]` into `out_obj + 16`, wiping scratch.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_init_raw_routine() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_hmac_sha256_init_raw",
      sexp(sexp(al_sym("$x7"), al_sym("kp"), al_sym("klen"), al_sym("out_obj"))),
      al_sym("val"),
      sexp(
        al_sym("call-void"),
        "rt_w1d_hmac_sha256_midstate_raw",
        al_sym("kp"),
        al_sym("klen"),
        sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("out_obj"), int64_t{16}))
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), sexp(al_sym("call"), "rt_w1d_sha256_hw_flag"), int64_t{0}),
        sexp(al_sym("call-void"), "rt_w1d_aes_scrub_stack")
      ),
      sexp(
        al_sym("ret"),
        sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("out_obj"), int64_t{2}))
      )
    )
  );
}

/// Frameless tailcall entrypoint `bytes-hmac-sha256-init(key) -> str(64)` plus GC-safe slow/sandbox helper.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_init_builtin() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_hmac_sha256_init_slow",
      sexp(sexp(al_sym("key"), al_sym("val"))),
      al_sym("val"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("klen0"),
            sexp(
              al_sym("$x6"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("key")), int64_t{2}),
              int64_t{8}
            ),
            al_sym("kcost"),
            sexp(
              al_sym("select"),
              sexp(al_sym(">"), al_sym("klen0"), int64_t{64}),
              al_sym("klen0"),
              int64_t{0}
            )
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sb_charge",
            sexp(al_sym("+"), int64_t{2}, sexp(al_sym("shr"), al_sym("kcost"), int64_t{6}))
          )
        )
      ),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{64})),
          sexp(
            al_sym("$x2"),
            al_sym("ok"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("key")), int64_t{2}),
            al_sym("klen"),
            sexp(al_sym("$x6"), al_sym("ok"), int64_t{8}),
            al_sym("oo"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2})
          )
        ),
        sexp(
          al_sym("tailcall"),
          "rt_w1d_hmac_sha256_init_raw",
          sexp(al_sym("+"), al_sym("ok"), int64_t{16}),
          al_sym("klen"),
          al_sym("oo")
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_hmac_sha256_init",
      sexp(sexp(al_sym("key"), al_sym("val"))),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("wk"), sexp(al_sym("val->i64"), al_sym("key"))),
        sexp(
          al_sym("$x16"),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wk"), int64_t{7}), int64_t{2}),
          "rt_w1d_err_not_str_val"
        ),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("hp0"),
            sexp(al_sym("hp-get")),
            al_sym("lim"),
            sexp(al_sym("hl-get")),
            al_sym("nxt"),
            sexp(al_sym("+"), al_sym("hp0"), int64_t{88})
          ),
          sexp(
            al_sym("$x16"),
            sexp(
              al_sym("or"),
              sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
              sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
              sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
              sexp(al_sym("u>"), al_sym("nxt"), al_sym("lim"))
            ),
            "rt_w1d_hmac_sha256_init_slow",
            al_sym("key")
          ),
          sexp(al_sym("hp-set"), al_sym("nxt")),
          sexp(
            al_sym("let*"),
            sexp(
              sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0"))),
              sexp(
                al_sym("$x2"),
                al_sym("ok"),
                sexp(al_sym("-"), al_sym("wk"), int64_t{2}),
                al_sym("klen"),
                sexp(al_sym("$x6"), al_sym("ok"), int64_t{8})
              )
            ),
            sexp(
              al_sym("$x3"),
              al_sym("op"),
              int64_t{0},
              int64_t{22544},
              int64_t{8},
              int64_t{64},
              int64_t{80},
              int64_t{0}
            ),
            sexp(
              al_sym("tailcall"),
              "rt_w1d_hmac_sha256_init_raw",
              sexp(al_sym("+"), al_sym("ok"), int64_t{16}),
              al_sym("klen"),
              al_sym("hp0")
            )
          )
        )
      )
    )
  );
}

/// Compute 32-byte HMAC-SHA256 tag from precomputed 64-byte midstate `stp` into `out_obj + 16`, wiping scratch.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_mac_raw_routine() {
  return sexp(sexp(al_sym("routine"), "rt_w1d_hmac_sha256_mac_raw", sexp(sexp(al_sym("$x7"), al_sym("stp"), al_sym("mp"), al_sym("mlen"), al_sym("out_obj"))), al_sym("val"), sexp(
    al_sym("let*"),
    sexp(
      sexp(al_sym("scratch"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{160})),
      sexp(
        al_sym("mblk"),
        al_sym("ptr"),
        sexp(al_sym("ptr+"), al_sym("scratch"), int64_t{32})
      ),
      sexp(al_sym("sptr"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("stp"))),
      sexp(
        al_sym("$x2"),
        al_sym("shani"),
        sexp(al_sym("call"), "rt_w1d_sha256_hw_flag"),
        al_sym("pos"),
        int64_t{0}
      )
    ),
    sexp(
      al_sym("vstore"),
      sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
      al_sym("scratch"),
      int64_t{0},
      sexp(
        al_sym("vload"),
        sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
        al_sym("sptr"),
        int64_t{0}
      )
    ),
    sexp(
      al_sym("vstore"),
      sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
      al_sym("scratch"),
      int64_t{16},
      sexp(
        al_sym("vload"),
        sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
        al_sym("sptr"),
        int64_t{16}
      )
    ),
    sexp(
      al_sym("if"),
      sexp(al_sym(">="), al_sym("mlen"), int64_t{64}),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("nblks"), sexp(al_sym("shr"), al_sym("mlen"), int64_t{6})),
        sexp(
          al_sym("$x12"),
          al_sym("shani"),
          sexp(
            al_sym("call-void"),
            "rt_sha256_blocks_shani",
            al_sym("scratch"),
            al_sym("mp"),
            al_sym("nblks")
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sha256_blocks_scalar",
            al_sym("scratch"),
            al_sym("mp"),
            al_sym("nblks")
          )
        ),
        sexp(al_sym("set!"), al_sym("pos"), sexp(al_sym("shl"), al_sym("nblks"), int64_t{6}))
      )
    ),
    sexp(
      al_sym("let"),
      sexp(
        sexp(al_sym("rem"), al_sym("i64"), sexp(al_sym("-"), al_sym("mlen"), al_sym("pos"))),
        sexp(
          al_sym("mptr"),
          al_sym("ptr"),
          sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("mp"), al_sym("pos")))
        )
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym(">="), al_sym("rem"), int64_t{56}),
        sexp(
          al_sym("progn"),
          sexp(
            al_sym("$x3"),
            al_sym("mblk"),
            int64_t{0},
            sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), int64_t{0}),
            int64_t{8},
            sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), int64_t{8}),
            int64_t{16},
            sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), int64_t{16}),
            int64_t{24},
            sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), int64_t{24}),
            int64_t{32},
            sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), int64_t{32}),
            int64_t{40},
            sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), int64_t{40}),
            int64_t{48},
            sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), int64_t{48}),
            int64_t{56},
            int64_t{0}
          ),
          sexp(
            al_sym("$x9"),
            sexp(al_sym("i"), int64_t{56}),
            sexp(
              al_sym("while"),
              sexp(al_sym("<"), al_sym("i"), al_sym("rem")),
              sexp(
                al_sym("store"),
                al_sym("i8"),
                al_sym("mblk"),
                al_sym("i"),
                sexp(al_sym("load"), al_sym("i8"), al_sym("mptr"), al_sym("i"))
              ),
              sexp(al_sym("$x23"), al_sym("i"), int64_t{1})
            )
          ),
          sexp(al_sym("$x4"), al_sym("mblk"), al_sym("rem"), int64_t{128}),
          sexp(
            al_sym("$x3"),
            al_sym("mblk"),
            int64_t{64},
            int64_t{0},
            int64_t{72},
            int64_t{0},
            int64_t{80},
            int64_t{0},
            int64_t{88},
            int64_t{0},
            int64_t{96},
            int64_t{0},
            int64_t{104},
            int64_t{0},
            int64_t{112},
            int64_t{0},
            int64_t{120},
            sexp(
              al_sym("bswap64"),
              sexp(al_sym("shl"), sexp(al_sym("+"), int64_t{64}, al_sym("mlen")), int64_t{3})
            )
          ),
          sexp(
            al_sym("$x12"),
            al_sym("shani"),
            sexp(
              al_sym("call-void"),
              "rt_sha256_blocks_shani",
              al_sym("scratch"),
              sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
              int64_t{2}
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sha256_blocks_scalar",
              al_sym("scratch"),
              sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
              int64_t{2}
            )
          )
        ),
        sexp(
          al_sym("$x9"),
          sexp(al_sym("i"), int64_t{0}),
          sexp(
            al_sym("while"),
            sexp(al_sym("<="), sexp(al_sym("+"), al_sym("i"), int64_t{8}), al_sym("rem")),
            sexp(
              al_sym("store"),
              al_sym("i64"),
              al_sym("mblk"),
              al_sym("i"),
              sexp(al_sym("load"), al_sym("i64"), al_sym("mptr"), al_sym("i"))
            ),
            sexp(al_sym("$x23"), al_sym("i"), int64_t{8})
          ),
          sexp(
            al_sym("$x9"),
            sexp(al_sym("z"), al_sym("i")),
            sexp(
              al_sym("while"),
              sexp(al_sym("<"), al_sym("z"), int64_t{56}),
              sexp(al_sym("store"), al_sym("i64"), al_sym("mblk"), al_sym("z"), int64_t{0}),
              sexp(al_sym("$x23"), al_sym("z"), int64_t{8})
            )
          ),
          sexp(
            al_sym("while"),
            sexp(al_sym("<"), al_sym("i"), al_sym("rem")),
            sexp(
              al_sym("store"),
              al_sym("i8"),
              al_sym("mblk"),
              al_sym("i"),
              sexp(al_sym("load"), al_sym("i8"), al_sym("mptr"), al_sym("i"))
            ),
            sexp(al_sym("$x23"), al_sym("i"), int64_t{1})
          ),
          sexp(al_sym("$x4"), al_sym("mblk"), al_sym("rem"), int64_t{128}),
          sexp(
            al_sym("store"),
            al_sym("i64"),
            al_sym("mblk"),
            int64_t{56},
            sexp(
              al_sym("bswap64"),
              sexp(al_sym("shl"), sexp(al_sym("+"), int64_t{64}, al_sym("mlen")), int64_t{3})
            )
          ),
          sexp(
            al_sym("$x12"),
            al_sym("shani"),
            sexp(
              al_sym("call-void"),
              "rt_sha256_blocks_shani",
              al_sym("scratch"),
              sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
              int64_t{1}
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sha256_blocks_scalar",
              al_sym("scratch"),
              sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
              int64_t{1}
            )
          )
        )
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{32},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{0})
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{36},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{4})
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{40},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{8})
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{44},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{12})
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{48},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{16})
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{52},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{20})
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{56},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{24})
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("scratch"),
      int64_t{60},
      sexp(
        al_sym("bswap32"),
        sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{28})
      )
    ),
    sexp(
      al_sym("let"),
      sexp(
        sexp(
          al_sym("hcp"),
          al_sym("ptr"),
          sexp(
            al_sym("i64->ptr"),
            sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_hmac_consts"))
          )
        )
      ),
      sexp(
        al_sym("vstore"),
        sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
        al_sym("scratch"),
        int64_t{64},
        sexp(
          al_sym("vload"),
          sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
          al_sym("hcp"),
          int64_t{32}
        )
      ),
      sexp(
        al_sym("vstore"),
        sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
        al_sym("scratch"),
        int64_t{80},
        sexp(
          al_sym("vload"),
          sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
          al_sym("hcp"),
          int64_t{48}
        )
      )
    ),
    sexp(
      al_sym("vstore"),
      sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
      al_sym("scratch"),
      int64_t{0},
      sexp(
        al_sym("vload"),
        sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
        al_sym("sptr"),
        int64_t{32}
      )
    ),
    sexp(
      al_sym("vstore"),
      sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
      al_sym("scratch"),
      int64_t{16},
      sexp(
        al_sym("vload"),
        sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
        al_sym("sptr"),
        int64_t{48}
      )
    ),
    sexp(
      al_sym("$x12"),
      al_sym("shani"),
      sexp(
        al_sym("call-void"),
        "rt_sha256_blocks_shani",
        al_sym("scratch"),
        sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
        int64_t{1}
      ),
      sexp(
        al_sym("call-void"),
        "rt_w1d_sha256_blocks_scalar",
        al_sym("scratch"),
        sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
        int64_t{1}
      )
    ),
    sexp(
      al_sym("let"),
      sexp(
        sexp(
          al_sym("op"),
          al_sym("ptr"),
          sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("out_obj"), int64_t{16}))
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{0},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{0})
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{4},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{4})
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{8},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{8})
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{12},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{12})
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{16},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{16})
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{20},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{20})
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{24},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{24})
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        int64_t{28},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), int64_t{28})
        )
      )
    ),
    sexp(
      al_sym("$x9"),
      sexp(
        al_sym("base"),
        sexp(al_sym("ptr->i64"), al_sym("scratch")),
        al_sym("wi"),
        int64_t{0}
      ),
      sexp(
        al_sym("while"),
        sexp(al_sym("<"), al_sym("wi"), int64_t{160}),
        sexp(
          al_sym("store-rel"),
          al_sym("i64"),
          sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("base"), al_sym("wi"))),
          int64_t{0},
          int64_t{0}
        ),
        sexp(al_sym("$x23"), al_sym("wi"), int64_t{8})
      )
    ),
    sexp(al_sym("fence")),
    sexp(
      al_sym("ret"),
      sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("out_obj"), int64_t{2}))
    )
  )));
}

/// Frameless tailcall entrypoint `bytes-hmac-sha256-mac(state64, msg) -> str(32)` plus error and GC-safe slow helpers.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_mac_builtin() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_hmac_sha256_bad_st",
      nullptr,
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noreturn")),
      sexp(
        al_sym("call-void"),
        "rt_fatal_str",
        sexp(al_sym("data"), "rt_d_hmac_sha256_bad_st")
      ),
      sexp(al_sym("ret"), sexp(nullptr))
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_hmac_sha256_mac_slow",
      sexp(sexp(al_sym("state64"), al_sym("val")), sexp(al_sym("msg"), al_sym("val"))),
      al_sym("val"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
        sexp(
          al_sym("call-void"),
          "rt_w1d_sb_charge",
          sexp(
            al_sym("+"),
            int64_t{2},
            sexp(
              al_sym("shr"),
              sexp(
                al_sym("$x6"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("msg")), int64_t{2}),
                int64_t{8}
              ),
              int64_t{6}
            )
          )
        )
      ),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{32})),
          sexp(
            al_sym("$x2"),
            al_sym("os"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("state64")), int64_t{2}),
            al_sym("om"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("msg")), int64_t{2}),
            al_sym("mlen"),
            sexp(al_sym("$x6"), al_sym("om"), int64_t{8}),
            al_sym("oo"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2})
          )
        ),
        sexp(
          al_sym("tailcall"),
          "rt_w1d_hmac_sha256_mac_raw",
          sexp(al_sym("+"), al_sym("os"), int64_t{16}),
          sexp(al_sym("+"), al_sym("om"), int64_t{16}),
          al_sym("mlen"),
          al_sym("oo")
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_hmac_sha256_mac",
      sexp(sexp(al_sym("state64"), al_sym("val")), sexp(al_sym("msg"), al_sym("val"))),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("ws"),
          sexp(al_sym("val->i64"), al_sym("state64")),
          al_sym("wm"),
          sexp(al_sym("val->i64"), al_sym("msg"))
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("ws"), int64_t{7}), int64_t{2}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wm"), int64_t{7}), int64_t{2})
          ),
          "rt_w1d_err_not_str_val"
        ),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("os0"),
            sexp(al_sym("-"), al_sym("ws"), int64_t{2}),
            al_sym("om0"),
            sexp(al_sym("-"), al_sym("wm"), int64_t{2})
          ),
          sexp(
            al_sym("$x16"),
            sexp(al_sym("!="), sexp(al_sym("$x6"), al_sym("os0"), int64_t{8}), int64_t{64}),
            "rt_w1d_hmac_sha256_bad_st"
          ),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("hp0"),
              sexp(al_sym("hp-get")),
              al_sym("lim"),
              sexp(al_sym("hl-get")),
              al_sym("nxt"),
              sexp(al_sym("+"), al_sym("hp0"), int64_t{56})
            ),
            sexp(
              al_sym("$x16"),
              sexp(
                al_sym("or"),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
                sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
                sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
                sexp(al_sym("u>"), al_sym("nxt"), al_sym("lim"))
              ),
              "rt_w1d_hmac_sha256_mac_slow",
              al_sym("state64"),
              al_sym("msg")
            ),
            sexp(al_sym("hp-set"), al_sym("nxt")),
            sexp(
              al_sym("let"),
              sexp(
                sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0"))),
                sexp(al_sym("mlen0"), al_sym("i64"), sexp(al_sym("$x6"), al_sym("om0"), int64_t{8}))
              ),
              sexp(
                al_sym("$x3"),
                al_sym("op"),
                int64_t{0},
                int64_t{14352},
                int64_t{8},
                int64_t{32},
                int64_t{48},
                int64_t{0}
              ),
              sexp(
                al_sym("tailcall"),
                "rt_w1d_hmac_sha256_mac_raw",
                sexp(al_sym("+"), al_sym("os0"), int64_t{16}),
                sexp(al_sym("+"), al_sym("om0"), int64_t{16}),
                al_sym("mlen0"),
                al_sym("hp0")
              )
            )
          )
        )
      )
    )
  );
}

/// Compress `nblks` 64-byte blocks starting from SHA-256 IV into raw 32-byte midstate `out_obj + 16`.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha256_midstate_routines() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_sha256_mid_bad_blk",
      nullptr,
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noreturn")),
      sexp(
        al_sym("call-void"),
        "rt_fatal_str",
        sexp(al_sym("data"), "rt_d_sha256_mid_bad_blk")
      ),
      sexp(al_sym("ret"), sexp(nullptr))
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sha256_midstate_raw",
      sexp(sexp(al_sym("$x7"), al_sym("bp"), al_sym("nblks"), al_sym("out_obj"))),
      al_sym("val"),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(
            al_sym("h0p"),
            al_sym("ptr"),
            sexp(al_sym("i64->ptr"), sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_sha_h0")))
          ),
          sexp(
            al_sym("op"),
            al_sym("ptr"),
            sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("out_obj"), int64_t{16}))
          ),
          sexp(al_sym("shani"), al_sym("i64"), sexp(al_sym("call"), "rt_w1d_sha256_hw_flag"))
        ),
        sexp(
          al_sym("vstore"),
          sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
          al_sym("op"),
          int64_t{0},
          sexp(
            al_sym("vload"),
            sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
            al_sym("h0p"),
            int64_t{0}
          )
        ),
        sexp(
          al_sym("vstore"),
          sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
          al_sym("op"),
          int64_t{16},
          sexp(
            al_sym("vload"),
            sexp(al_sym("vec"), al_sym("i8"), int64_t{16}),
            al_sym("h0p"),
            int64_t{16}
          )
        ),
        sexp(
          al_sym("$x12"),
          al_sym("shani"),
          sexp(
            al_sym("call-void"),
            "rt_sha256_blocks_shani",
            al_sym("op"),
            al_sym("bp"),
            al_sym("nblks")
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sha256_blocks_scalar",
            al_sym("op"),
            al_sym("bp"),
            al_sym("nblks")
          )
        ),
        sexp(
          al_sym("ret"),
          sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("out_obj"), int64_t{2}))
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sha256_midstate_slow",
      sexp(sexp(al_sym("blk"), al_sym("val"))),
      al_sym("val"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
        sexp(
          al_sym("call-void"),
          "rt_w1d_sb_charge",
          sexp(
            al_sym("shr"),
            sexp(
              al_sym("$x6"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("blk")), int64_t{2}),
              int64_t{8}
            ),
            int64_t{6}
          )
        )
      ),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{32})),
          sexp(
            al_sym("$x2"),
            al_sym("ob"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("blk")), int64_t{2}),
            al_sym("nblks"),
            sexp(al_sym("shr"), sexp(al_sym("$x6"), al_sym("ob"), int64_t{8}), int64_t{6}),
            al_sym("oo"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2})
          )
        ),
        sexp(
          al_sym("tailcall"),
          "rt_w1d_sha256_midstate_raw",
          sexp(al_sym("+"), al_sym("ob"), int64_t{16}),
          al_sym("nblks"),
          al_sym("oo")
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_sha256_midstate",
      sexp(sexp(al_sym("blk"), al_sym("val"))),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("wb"), sexp(al_sym("val->i64"), al_sym("blk"))),
        sexp(
          al_sym("$x16"),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wb"), int64_t{7}), int64_t{2}),
          "rt_w1d_err_not_str_val"
        ),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("ob"),
            sexp(al_sym("-"), al_sym("wb"), int64_t{2}),
            al_sym("blen"),
            sexp(al_sym("$x6"), al_sym("ob"), int64_t{8})
          ),
          sexp(
            al_sym("$x16"),
            sexp(
              al_sym("or"),
              sexp(al_sym("<="), al_sym("blen"), int64_t{0}),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("blen"), int64_t{63}), int64_t{0})
            ),
            "rt_w1d_sha256_mid_bad_blk"
          ),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("hp0"),
              sexp(al_sym("hp-get")),
              al_sym("lim"),
              sexp(al_sym("hl-get")),
              al_sym("nxt"),
              sexp(al_sym("+"), al_sym("hp0"), int64_t{56})
            ),
            sexp(
              al_sym("$x16"),
              sexp(
                al_sym("or"),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
                sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
                sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
                sexp(al_sym("u>"), al_sym("nxt"), al_sym("lim"))
              ),
              "rt_w1d_sha256_midstate_slow",
              al_sym("blk")
            ),
            sexp(al_sym("hp-set"), al_sym("nxt")),
            sexp(
              al_sym("let"),
              sexp(sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0")))),
              sexp(
                al_sym("$x3"),
                al_sym("op"),
                int64_t{0},
                int64_t{14352},
                int64_t{8},
                int64_t{32},
                int64_t{48},
                int64_t{0}
              ),
              sexp(
                al_sym("tailcall"),
                "rt_w1d_sha256_midstate_raw",
                sexp(al_sym("+"), al_sym("ob"), int64_t{16}),
                sexp(al_sym("shr"), al_sym("blen"), int64_t{6}),
                al_sym("hp0")
              )
            )
          )
        )
      )
    )
  );
}

/// Finalize SHA-256 from precomputed 32-byte midstate over `hdr || span[mp_i64..mp_i64+mlen)` with total byte length
/// `pfx + len(hdr) + mlen`, writing `out_len` (`1..32`) bytes into `out_obj + 16` and scrubbing stack scratch.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha256_from_mid_raw_routine() {
  return sexp(sexp(al_sym("routine"), "rt_w1d_sha256_from_mid_raw", sexp(
    sexp(
      al_sym("$x7"),
      al_sym("st_p"),
      al_sym("hdr_obj"),
      al_sym("mp_i64"),
      al_sym("mlen"),
      al_sym("pfx"),
      al_sym("out_obj")
    )
  ), al_sym("val"), sexp(al_sym("let*"), sexp(
    sexp(al_sym("scratch"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{160})),
    sexp(
      al_sym("mblk"),
      al_sym("ptr"),
      sexp(al_sym("ptr+"), al_sym("scratch"), int64_t{32})
    ),
    sexp(al_sym("sptr"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("st_p"))),
    sexp(
      al_sym("hp"),
      al_sym("ptr"),
      sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("hdr_obj"), int64_t{16}))
    ),
    sexp(al_sym("hlen"), al_sym("i64"), sexp(al_sym("$x6"), al_sym("hdr_obj"), int64_t{8})),
    sexp(al_sym("mp"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("mp_i64"))),
    sexp(
      al_sym("$x2"),
      al_sym("olen"),
      sexp(al_sym("$x6"), al_sym("out_obj"), int64_t{8}),
      al_sym("tot_tail"),
      sexp(al_sym("+"), al_sym("hlen"), al_sym("mlen")),
      al_sym("tot_bits_be"),
      sexp(
        al_sym("bswap64"),
        sexp(al_sym("shl"), sexp(al_sym("+"), al_sym("pfx"), al_sym("tot_tail")), int64_t{3})
      ),
      al_sym("shani"),
      sexp(al_sym("call"), "rt_w1d_sha256_hw_flag"),
      al_sym("wipe_n"),
      int64_t{96}
    )
  ), sexp(
    al_sym("$x3"),
    al_sym("scratch"),
    int64_t{0},
    sexp(al_sym("load"), al_sym("i64"), al_sym("sptr"), int64_t{0}),
    int64_t{8},
    sexp(al_sym("load"), al_sym("i64"), al_sym("sptr"), int64_t{8}),
    int64_t{16},
    sexp(al_sym("load"), al_sym("i64"), al_sym("sptr"), int64_t{16}),
    int64_t{24},
    sexp(al_sym("load"), al_sym("i64"), al_sym("sptr"), int64_t{24})
  ), sexp(
    al_sym("if"),
    sexp(al_sym("<"), al_sym("tot_tail"), int64_t{56}),
    sexp(
      al_sym("progn"),
      sexp(
        al_sym("$x3"),
        al_sym("mblk"),
        int64_t{0},
        int64_t{0},
        int64_t{8},
        int64_t{0},
        int64_t{16},
        int64_t{0},
        int64_t{24},
        int64_t{0},
        int64_t{32},
        int64_t{0},
        int64_t{40},
        int64_t{0},
        int64_t{48},
        int64_t{0}
      ),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("i"), int64_t{0}),
        sexp(
          al_sym("while"),
          sexp(al_sym("<="), sexp(al_sym("+"), al_sym("i"), int64_t{8}), al_sym("hlen")),
          sexp(
            al_sym("store"),
            al_sym("i64"),
            al_sym("mblk"),
            al_sym("i"),
            sexp(al_sym("load"), al_sym("i64"), al_sym("hp"), al_sym("i"))
          ),
          sexp(al_sym("$x23"), al_sym("i"), int64_t{8})
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("i"), al_sym("hlen")),
          sexp(
            al_sym("store"),
            al_sym("i8"),
            al_sym("mblk"),
            al_sym("i"),
            sexp(al_sym("load"), al_sym("i8"), al_sym("hp"), al_sym("i"))
          ),
          sexp(al_sym("$x23"), al_sym("i"), int64_t{1})
        )
      ),
      sexp(
        al_sym("let"),
        sexp(
          sexp(al_sym("j"), al_sym("i64"), int64_t{0}),
          sexp(al_sym("dst"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("mblk"), al_sym("hlen")))
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<="), sexp(al_sym("+"), al_sym("j"), int64_t{8}), al_sym("mlen")),
          sexp(
            al_sym("store"),
            al_sym("i64"),
            al_sym("dst"),
            al_sym("j"),
            sexp(al_sym("load"), al_sym("i64"), al_sym("mp"), al_sym("j"))
          ),
          sexp(al_sym("$x23"), al_sym("j"), int64_t{8})
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("j"), al_sym("mlen")),
          sexp(
            al_sym("store"),
            al_sym("i8"),
            al_sym("dst"),
            al_sym("j"),
            sexp(al_sym("load"), al_sym("i8"), al_sym("mp"), al_sym("j"))
          ),
          sexp(al_sym("$x23"), al_sym("j"), int64_t{1})
        )
      ),
      sexp(al_sym("$x4"), al_sym("mblk"), al_sym("tot_tail"), int64_t{128}),
      sexp(al_sym("store"), al_sym("i64"), al_sym("mblk"), int64_t{56}, al_sym("tot_bits_be")),
      sexp(
        al_sym("$x12"),
        al_sym("shani"),
        sexp(
          al_sym("call-void"),
          "rt_sha256_blocks_shani",
          al_sym("scratch"),
          sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
          int64_t{1}
        ),
        sexp(
          al_sym("call-void"),
          "rt_w1d_sha256_blocks_scalar",
          al_sym("scratch"),
          sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
          int64_t{1}
        )
      )
    ),
    sexp(
      al_sym("$x9"),
      sexp(al_sym("fill"), int64_t{0}, al_sym("hpos"), int64_t{0}, al_sym("mpos"), int64_t{0}),
      sexp(al_sym("set!"), al_sym("wipe_n"), int64_t{160}),
      sexp(
        al_sym("if"),
        sexp(al_sym(">="), al_sym("hlen"), int64_t{64}),
        sexp(
          al_sym("$x9"),
          sexp(al_sym("nb"), sexp(al_sym("shr"), al_sym("hlen"), int64_t{6})),
          sexp(
            al_sym("$x12"),
            al_sym("shani"),
            sexp(
              al_sym("call-void"),
              "rt_sha256_blocks_shani",
              al_sym("scratch"),
              sexp(al_sym("+"), al_sym("hdr_obj"), int64_t{16}),
              al_sym("nb")
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sha256_blocks_scalar",
              al_sym("scratch"),
              sexp(al_sym("+"), al_sym("hdr_obj"), int64_t{16}),
              al_sym("nb")
            )
          ),
          sexp(al_sym("set!"), al_sym("hpos"), sexp(al_sym("shl"), al_sym("nb"), int64_t{6}))
        )
      ),
      sexp(
        al_sym("let"),
        sexp(
          sexp(al_sym("hrem"), al_sym("i64"), sexp(al_sym("-"), al_sym("hlen"), al_sym("hpos"))),
          sexp(al_sym("hsrc"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("hp"), al_sym("hpos"))),
          sexp(al_sym("hi"), al_sym("i64"), int64_t{0})
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("hi"), al_sym("hrem")),
          sexp(
            al_sym("store"),
            al_sym("i8"),
            al_sym("mblk"),
            al_sym("hi"),
            sexp(al_sym("load"), al_sym("i8"), al_sym("hsrc"), al_sym("hi"))
          ),
          sexp(al_sym("$x23"), al_sym("hi"), int64_t{1})
        ),
        sexp(al_sym("set!"), al_sym("fill"), al_sym("hrem"))
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym(">"), al_sym("fill"), int64_t{0}),
        sexp(
          al_sym("$x9"),
          sexp(al_sym("need"), sexp(al_sym("-"), int64_t{64}, al_sym("fill"))),
          sexp(
            al_sym("if"),
            sexp(al_sym(">="), al_sym("mlen"), al_sym("need")),
            sexp(
              al_sym("let"),
              sexp(
                sexp(al_sym("k"), al_sym("i64"), int64_t{0}),
                sexp(al_sym("dst"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("mblk"), al_sym("fill")))
              ),
              sexp(
                al_sym("while"),
                sexp(al_sym("<"), al_sym("k"), al_sym("need")),
                sexp(
                  al_sym("store"),
                  al_sym("i8"),
                  al_sym("dst"),
                  al_sym("k"),
                  sexp(al_sym("load"), al_sym("i8"), al_sym("mp"), al_sym("k"))
                ),
                sexp(al_sym("$x23"), al_sym("k"), int64_t{1})
              ),
              sexp(
                al_sym("$x12"),
                al_sym("shani"),
                sexp(
                  al_sym("call-void"),
                  "rt_sha256_blocks_shani",
                  al_sym("scratch"),
                  sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
                  int64_t{1}
                ),
                sexp(
                  al_sym("call-void"),
                  "rt_w1d_sha256_blocks_scalar",
                  al_sym("scratch"),
                  sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
                  int64_t{1}
                )
              ),
              sexp(al_sym("$x10"), al_sym("fill"), int64_t{0}, al_sym("mpos"), al_sym("need"))
            ),
            sexp(
              al_sym("let"),
              sexp(
                sexp(al_sym("k"), al_sym("i64"), int64_t{0}),
                sexp(al_sym("dst"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("mblk"), al_sym("fill")))
              ),
              sexp(
                al_sym("while"),
                sexp(al_sym("<"), al_sym("k"), al_sym("mlen")),
                sexp(
                  al_sym("store"),
                  al_sym("i8"),
                  al_sym("dst"),
                  al_sym("k"),
                  sexp(al_sym("load"), al_sym("i8"), al_sym("mp"), al_sym("k"))
                ),
                sexp(al_sym("$x23"), al_sym("k"), int64_t{1})
              ),
              sexp(al_sym("$x23"), al_sym("fill"), al_sym("mlen")),
              sexp(al_sym("set!"), al_sym("mpos"), al_sym("mlen"))
            )
          )
        )
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym(">="), sexp(al_sym("-"), al_sym("mlen"), al_sym("mpos")), int64_t{64}),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("nb"),
            sexp(al_sym("shr"), sexp(al_sym("-"), al_sym("mlen"), al_sym("mpos")), int64_t{6})
          ),
          sexp(
            al_sym("$x12"),
            al_sym("shani"),
            sexp(
              al_sym("call-void"),
              "rt_sha256_blocks_shani",
              al_sym("scratch"),
              sexp(al_sym("+"), al_sym("mp_i64"), al_sym("mpos")),
              al_sym("nb")
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sha256_blocks_scalar",
              al_sym("scratch"),
              sexp(al_sym("+"), al_sym("mp_i64"), al_sym("mpos")),
              al_sym("nb")
            )
          ),
          sexp(al_sym("$x23"), al_sym("mpos"), sexp(al_sym("shl"), al_sym("nb"), int64_t{6}))
        )
      ),
      sexp(
        al_sym("let"),
        sexp(
          sexp(al_sym("mrem"), al_sym("i64"), sexp(al_sym("-"), al_sym("mlen"), al_sym("mpos"))),
          sexp(al_sym("msrc"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("mp"), al_sym("mpos"))),
          sexp(al_sym("mi"), al_sym("i64"), int64_t{0})
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("mi"), al_sym("mrem")),
          sexp(
            al_sym("store"),
            al_sym("i8"),
            al_sym("mblk"),
            sexp(al_sym("+"), al_sym("fill"), al_sym("mi")),
            sexp(al_sym("load"), al_sym("i8"), al_sym("msrc"), al_sym("mi"))
          ),
          sexp(al_sym("$x23"), al_sym("mi"), int64_t{1})
        ),
        sexp(al_sym("$x23"), al_sym("fill"), al_sym("mrem"))
      ),
      sexp(al_sym("$x4"), al_sym("mblk"), al_sym("fill"), int64_t{128}),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("zi"), sexp(al_sym("+"), al_sym("fill"), int64_t{1})),
        sexp(
          al_sym("if"),
          sexp(al_sym(">="), al_sym("fill"), int64_t{56}),
          sexp(
            al_sym("progn"),
            sexp(
              al_sym("while"),
              sexp(al_sym("<"), al_sym("zi"), int64_t{120}),
              sexp(al_sym("$x4"), al_sym("mblk"), al_sym("zi"), int64_t{0}),
              sexp(al_sym("$x23"), al_sym("zi"), int64_t{1})
            ),
            sexp(
              al_sym("store"),
              al_sym("i64"),
              al_sym("mblk"),
              int64_t{120},
              al_sym("tot_bits_be")
            ),
            sexp(
              al_sym("$x12"),
              al_sym("shani"),
              sexp(
                al_sym("call-void"),
                "rt_sha256_blocks_shani",
                al_sym("scratch"),
                sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
                int64_t{2}
              ),
              sexp(
                al_sym("call-void"),
                "rt_w1d_sha256_blocks_scalar",
                al_sym("scratch"),
                sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
                int64_t{2}
              )
            )
          ),
          sexp(
            al_sym("progn"),
            sexp(
              al_sym("while"),
              sexp(al_sym("<"), al_sym("zi"), int64_t{56}),
              sexp(al_sym("$x4"), al_sym("mblk"), al_sym("zi"), int64_t{0}),
              sexp(al_sym("$x23"), al_sym("zi"), int64_t{1})
            ),
            sexp(al_sym("store"), al_sym("i64"), al_sym("mblk"), int64_t{56}, al_sym("tot_bits_be")),
            sexp(
              al_sym("$x12"),
              al_sym("shani"),
              sexp(
                al_sym("call-void"),
                "rt_sha256_blocks_shani",
                al_sym("scratch"),
                sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
                int64_t{1}
              ),
              sexp(
                al_sym("call-void"),
                "rt_w1d_sha256_blocks_scalar",
                al_sym("scratch"),
                sexp(al_sym("+"), sexp(al_sym("ptr->i64"), al_sym("scratch")), int64_t{32}),
                int64_t{1}
              )
            )
          )
        )
      )
    )
  ), sexp(
    al_sym("let"),
    sexp(
      sexp(
        al_sym("op"),
        al_sym("ptr"),
        sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("out_obj"), int64_t{16}))
      ),
      sexp(al_sym("wi"), al_sym("i64"), int64_t{0})
    ),
    sexp(
      al_sym("while"),
      sexp(al_sym("<="), sexp(al_sym("+"), al_sym("wi"), int64_t{4}), al_sym("olen")),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("op"),
        al_sym("wi"),
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), al_sym("wi"))
        )
      ),
      sexp(al_sym("$x23"), al_sym("wi"), int64_t{4})
    ),
    sexp(
      al_sym("$x11"),
      sexp(al_sym("<"), al_sym("wi"), al_sym("olen")),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("mblk"),
        int64_t{0},
        sexp(
          al_sym("bswap32"),
          sexp(al_sym("load"), al_sym("i32"), al_sym("scratch"), al_sym("wi"))
        )
      ),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("bi"),
          int64_t{0},
          al_sym("rem"),
          sexp(al_sym("-"), al_sym("olen"), al_sym("wi"))
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("bi"), al_sym("rem")),
          sexp(
            al_sym("store"),
            al_sym("i8"),
            al_sym("op"),
            sexp(al_sym("+"), al_sym("wi"), al_sym("bi")),
            sexp(al_sym("load"), al_sym("i8"), al_sym("mblk"), al_sym("bi"))
          ),
          sexp(al_sym("$x23"), al_sym("bi"), int64_t{1})
        )
      )
    )
  ), sexp(
    al_sym("$x9"),
    sexp(
      al_sym("base"),
      sexp(al_sym("ptr->i64"), al_sym("scratch")),
      al_sym("zi"),
      int64_t{0}
    ),
    sexp(
      al_sym("while"),
      sexp(al_sym("<"), al_sym("zi"), al_sym("wipe_n")),
      sexp(
        al_sym("store-rel"),
        al_sym("i64"),
        sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("base"), al_sym("zi"))),
        int64_t{0},
        int64_t{0}
      ),
      sexp(al_sym("$x23"), al_sym("zi"), int64_t{8})
    )
  ), sexp(al_sym("fence")), sexp(
    al_sym("ret"),
    sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("out_obj"), int64_t{2}))
  ))));
}

/// Frameless tailcall entrypoint `bytes-sha256-from-midstate(st32, hdr, msg, prefix_bytes, out_len)` plus slow/error helpers.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha256_from_mid_builtin() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_sha256_mid_bad_arg",
      nullptr,
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noreturn")),
      sexp(
        al_sym("call-void"),
        "rt_fatal_str",
        sexp(al_sym("data"), "rt_d_sha256_mid_bad_arg")
      ),
      sexp(al_sym("ret"), sexp(nullptr))
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sha256_from_mid_slow",
      sexp(
        sexp(al_sym("st32"), al_sym("val")),
        sexp(al_sym("hdr"), al_sym("val")),
        sexp(al_sym("msg"), al_sym("val")),
        sexp(al_sym("pfx_v"), al_sym("val")),
        sexp(al_sym("olen_v"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("pfx"),
          sexp(al_sym("sar"), sexp(al_sym("val->i64"), al_sym("pfx_v")), int64_t{3}),
          al_sym("olen"),
          sexp(al_sym("sar"), sexp(al_sym("val->i64"), al_sym("olen_v")), int64_t{3})
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("hl"),
              sexp(
                al_sym("$x6"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("hdr")), int64_t{2}),
                int64_t{8}
              ),
              al_sym("ml"),
              sexp(
                al_sym("$x6"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("msg")), int64_t{2}),
                int64_t{8}
              )
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sb_charge",
              sexp(
                al_sym("+"),
                int64_t{1},
                sexp(
                  al_sym("shr"),
                  sexp(al_sym("+"), sexp(al_sym("+"), al_sym("hl"), al_sym("ml")), int64_t{8}),
                  int64_t{6}
                )
              )
            )
          )
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", al_sym("olen"))),
            sexp(
              al_sym("$x2"),
              al_sym("os"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("st32")), int64_t{2}),
              al_sym("oh"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("hdr")), int64_t{2}),
              al_sym("om"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("msg")), int64_t{2}),
              al_sym("ml"),
              sexp(al_sym("$x6"), al_sym("om"), int64_t{8}),
              al_sym("oo"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2})
            )
          ),
          sexp(
            al_sym("tailcall"),
            "rt_w1d_sha256_from_mid_raw",
            sexp(al_sym("+"), al_sym("os"), int64_t{16}),
            al_sym("oh"),
            sexp(al_sym("+"), al_sym("om"), int64_t{16}),
            al_sym("ml"),
            al_sym("pfx"),
            al_sym("oo")
          )
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_sha256_from_midstate",
      sexp(
        sexp(al_sym("st32"), al_sym("val")),
        sexp(al_sym("hdr"), al_sym("val")),
        sexp(al_sym("msg"), al_sym("val")),
        sexp(al_sym("pfx_v"), al_sym("val")),
        sexp(al_sym("olen_v"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("ws"),
          sexp(al_sym("val->i64"), al_sym("st32")),
          al_sym("wh"),
          sexp(al_sym("val->i64"), al_sym("hdr")),
          al_sym("wm"),
          sexp(al_sym("val->i64"), al_sym("msg")),
          al_sym("wp"),
          sexp(al_sym("val->i64"), al_sym("pfx_v")),
          al_sym("wo"),
          sexp(al_sym("val->i64"), al_sym("olen_v"))
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("ws"), int64_t{7}), int64_t{2}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wh"), int64_t{7}), int64_t{2}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wm"), int64_t{7}), int64_t{2})
          ),
          "rt_w1d_err_not_str_val"
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wp"), int64_t{7}), int64_t{0}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wo"), int64_t{7}), int64_t{0})
          ),
          "rt_w1d_err_not_num_val"
        ),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("os0"),
            sexp(al_sym("-"), al_sym("ws"), int64_t{2}),
            al_sym("oh0"),
            sexp(al_sym("-"), al_sym("wh"), int64_t{2}),
            al_sym("om0"),
            sexp(al_sym("-"), al_sym("wm"), int64_t{2}),
            al_sym("pfx"),
            sexp(al_sym("sar"), al_sym("wp"), int64_t{3}),
            al_sym("olen"),
            sexp(al_sym("sar"), al_sym("wo"), int64_t{3}),
            al_sym("hlen"),
            sexp(al_sym("$x6"), al_sym("oh0"), int64_t{8}),
            al_sym("mlen"),
            sexp(al_sym("$x6"), al_sym("om0"), int64_t{8})
          ),
          sexp(
            al_sym("$x16"),
            sexp(
              al_sym("or"),
              sexp(al_sym("!="), sexp(al_sym("$x6"), al_sym("os0"), int64_t{8}), int64_t{32}),
              sexp(al_sym("<"), al_sym("pfx"), int64_t{0}),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("pfx"), int64_t{63}), int64_t{0}),
              sexp(al_sym(">"), al_sym("pfx"), int64_t{72057594037927936LL}),
              sexp(al_sym("<"), al_sym("olen"), int64_t{1}),
              sexp(al_sym(">"), al_sym("olen"), int64_t{32}),
              sexp(al_sym(">"), sexp(al_sym("+"), al_sym("hlen"), al_sym("mlen")), int64_t{536870912})
            ),
            "rt_w1d_sha256_mid_bad_arg"
          ),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("totb"),
              sexp(al_sym("and"), sexp(al_sym("+"), al_sym("olen"), int64_t{24}), int64_t{-8}),
              al_sym("hp0"),
              sexp(al_sym("hp-get")),
              al_sym("lim"),
              sexp(al_sym("hl-get")),
              al_sym("nxt"),
              sexp(al_sym("+"), al_sym("hp0"), al_sym("totb"))
            ),
            sexp(
              al_sym("$x16"),
              sexp(
                al_sym("or"),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
                sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
                sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
                sexp(al_sym("u>"), al_sym("nxt"), al_sym("lim"))
              ),
              "rt_w1d_sha256_from_mid_slow",
              al_sym("st32"),
              al_sym("hdr"),
              al_sym("msg"),
              al_sym("pfx_v"),
              al_sym("olen_v")
            ),
            sexp(al_sym("hp-set"), al_sym("nxt")),
            sexp(
              al_sym("let"),
              sexp(sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0")))),
              sexp(
                al_sym("$x3"),
                al_sym("op"),
                int64_t{0},
                sexp(al_sym("or"), sexp(al_sym("shl"), al_sym("totb"), int64_t{8}), int64_t{16}),
                int64_t{8},
                al_sym("olen")
              ),
              sexp(
                al_sym("store"),
                al_sym("i64"),
                sexp(al_sym("i64->ptr"), al_sym("nxt")),
                int64_t{-8},
                int64_t{0}
              ),
              sexp(
                al_sym("tailcall"),
                "rt_w1d_sha256_from_mid_raw",
                sexp(al_sym("+"), al_sym("os0"), int64_t{16}),
                al_sym("oh0"),
                sexp(al_sym("+"), al_sym("om0"), int64_t{16}),
                al_sym("mlen"),
                al_sym("pfx"),
                al_sym("hp0")
              )
            )
          )
        )
      )
    )
  );
}

/// Frameless tailcall entrypoint `bytes-sha256-slice(hdr, data, off, slen) -> str(32)` computing zero-copy
/// SHA-256(hdr || data[off..off+slen)) via the shared SHA-NI / scalar streaming core.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha256_slice_builtin() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_sha256_slice_bad_arg",
      nullptr,
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noreturn")),
      sexp(
        al_sym("call-void"),
        "rt_fatal_str",
        sexp(al_sym("data"), "rt_d_sha256_slice_bad_arg")
      ),
      sexp(al_sym("ret"), sexp(nullptr))
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sha256_slice_slow",
      sexp(
        sexp(al_sym("hdr"), al_sym("val")),
        sexp(al_sym("data"), al_sym("val")),
        sexp(al_sym("off_v"), al_sym("val")),
        sexp(al_sym("slen_v"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("off"),
          sexp(al_sym("sar"), sexp(al_sym("val->i64"), al_sym("off_v")), int64_t{3}),
          al_sym("slen"),
          sexp(al_sym("sar"), sexp(al_sym("val->i64"), al_sym("slen_v")), int64_t{3})
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("hl"),
              sexp(
                al_sym("$x6"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("hdr")), int64_t{2}),
                int64_t{8}
              )
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sb_charge",
              sexp(
                al_sym("+"),
                int64_t{1},
                sexp(
                  al_sym("shr"),
                  sexp(al_sym("+"), sexp(al_sym("+"), al_sym("hl"), al_sym("slen")), int64_t{8}),
                  int64_t{6}
                )
              )
            )
          )
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{32})),
            sexp(
              al_sym("$x2"),
              al_sym("oh"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("hdr")), int64_t{2}),
              al_sym("od"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("data")), int64_t{2}),
              al_sym("oo"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2})
            )
          ),
          sexp(
            al_sym("tailcall"),
            "rt_w1d_sha256_from_mid_raw",
            sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_sha_h0")),
            al_sym("oh"),
            sexp(al_sym("+"), sexp(al_sym("+"), al_sym("od"), int64_t{16}), al_sym("off")),
            al_sym("slen"),
            int64_t{0},
            al_sym("oo")
          )
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_sha256_slice",
      sexp(
        sexp(al_sym("hdr"), al_sym("val")),
        sexp(al_sym("data"), al_sym("val")),
        sexp(al_sym("off_v"), al_sym("val")),
        sexp(al_sym("slen_v"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("wh"),
          sexp(al_sym("val->i64"), al_sym("hdr")),
          al_sym("wd"),
          sexp(al_sym("val->i64"), al_sym("data")),
          al_sym("wo"),
          sexp(al_sym("val->i64"), al_sym("off_v")),
          al_sym("wl"),
          sexp(al_sym("val->i64"), al_sym("slen_v"))
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wh"), int64_t{7}), int64_t{2}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wd"), int64_t{7}), int64_t{2})
          ),
          "rt_w1d_err_not_str_val"
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wo"), int64_t{7}), int64_t{0}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wl"), int64_t{7}), int64_t{0})
          ),
          "rt_w1d_err_not_num_val"
        ),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("oh0"),
            sexp(al_sym("-"), al_sym("wh"), int64_t{2}),
            al_sym("od0"),
            sexp(al_sym("-"), al_sym("wd"), int64_t{2}),
            al_sym("off"),
            sexp(al_sym("sar"), al_sym("wo"), int64_t{3}),
            al_sym("slen"),
            sexp(al_sym("sar"), al_sym("wl"), int64_t{3}),
            al_sym("hlen"),
            sexp(al_sym("$x6"), al_sym("oh0"), int64_t{8}),
            al_sym("dlen"),
            sexp(al_sym("$x6"), al_sym("od0"), int64_t{8})
          ),
          sexp(
            al_sym("$x16"),
            sexp(
              al_sym("or"),
              sexp(al_sym("<"), al_sym("off"), int64_t{0}),
              sexp(al_sym("<"), al_sym("slen"), int64_t{0}),
              sexp(al_sym(">"), al_sym("off"), al_sym("dlen")),
              sexp(al_sym(">"), al_sym("slen"), sexp(al_sym("-"), al_sym("dlen"), al_sym("off"))),
              sexp(al_sym(">"), sexp(al_sym("+"), al_sym("hlen"), al_sym("slen")), int64_t{536870912})
            ),
            "rt_w1d_sha256_slice_bad_arg"
          ),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("hp0"),
              sexp(al_sym("hp-get")),
              al_sym("lim"),
              sexp(al_sym("hl-get")),
              al_sym("nxt"),
              sexp(al_sym("+"), al_sym("hp0"), int64_t{56})
            ),
            sexp(
              al_sym("$x16"),
              sexp(
                al_sym("or"),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
                sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
                sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
                sexp(al_sym("u>"), al_sym("nxt"), al_sym("lim"))
              ),
              "rt_w1d_sha256_slice_slow",
              al_sym("hdr"),
              al_sym("data"),
              al_sym("off_v"),
              al_sym("slen_v")
            ),
            sexp(al_sym("hp-set"), al_sym("nxt")),
            sexp(
              al_sym("let"),
              sexp(sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0")))),
              sexp(
                al_sym("$x3"),
                al_sym("op"),
                int64_t{0},
                int64_t{14352},
                int64_t{8},
                int64_t{32},
                int64_t{48},
                int64_t{0}
              ),
              sexp(
                al_sym("tailcall"),
                "rt_w1d_sha256_from_mid_raw",
                sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_sha_h0")),
                al_sym("oh0"),
                sexp(al_sym("+"), sexp(al_sym("+"), al_sym("od0"), int64_t{16}), al_sym("off")),
                al_sym("slen"),
                int64_t{0},
                al_sym("hp0")
              )
            )
          )
        )
      )
    )
  );
}

/// Sharded MADV_DONTDUMP cache acquisition and rollback helpers for QUIC v1 packet protection SecretSlots.
/// Bundle layout in SecretSlot `h`: `aead_key(16/32) || iv(12) || hp_key(16/32)` (44 B suite 1, 76 B suites 2..3).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_quic_cache() {
  return sexp(sexp(
    al_sym("routine"),
    "rt_w1d_sslot_gcm_abort",
    sexp(sexp(al_sym("ep"), al_sym("i64"))),
    al_sym("->"),
    nullptr,
    sexp(al_sym("attrs"), al_sym("noguard")),
    sexp(al_sym("$x13"), al_sym("ep"), sexp(al_sym("ret"))),
    sexp(
      al_sym("let"),
      sexp(sexp(al_sym("e"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("ep")))),
      sexp(al_sym("call-void"), "rt_w1d_sslot_ent_lock", al_sym("e")),
      sexp(al_sym("store-rel"), al_sym("i64"), al_sym("e"), int64_t{0}, int64_t{0}),
      sexp(al_sym("store-rel"), al_sym("i64"), al_sym("e"), int64_t{16}, int64_t{0}),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("u"),
          sexp(
            al_sym("-"),
            sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{32}),
            int64_t{1}
          )
        ),
        sexp(al_sym("store"), al_sym("i64"), al_sym("e"), int64_t{32}, al_sym("u")),
        sexp(
          al_sym("$x13"),
          al_sym("u"),
          sexp(al_sym("call-void"), "rt_w1d_sslot_ent_zero", al_sym("e"))
        )
      ),
      sexp(al_sym("call-void"), "rt_w1d_sslot_ent_unlock", al_sym("e"))
    )
  ), sexp(al_sym("routine"), "rt_w1d_sslot_quic_acquire", sexp(
    sexp(al_sym("$x7"), al_sym("h"), al_sym("suite"), al_sym("fl")),
    sexp(al_sym("rawbuf"), al_sym("ptr")),
    sexp(al_sym("info"), al_sym("ptr"))
  ), al_sym("i64"), sexp(
    al_sym("$x3"),
    al_sym("info"),
    int64_t{0},
    int64_t{0},
    int64_t{8},
    int64_t{0},
    int64_t{16},
    int64_t{0}
  ), sexp(al_sym("$x14"), sexp(al_sym("<="), al_sym("h"), int64_t{0}), int64_t{-1}), sexp(al_sym("let*"), sexp(
    sexp(
      al_sym("$x2"),
      al_sym("kl"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
        int64_t{16},
        int64_t{32}
      ),
      al_sym("want"),
      sexp(al_sym("+"), sexp(al_sym("+"), al_sym("kl"), int64_t{12}), al_sym("kl")),
      al_sym("calg"),
      sexp(al_sym("+"), int64_t{30}, al_sym("suite")),
      al_sym("idx"),
      sexp(al_sym("and"), al_sym("h"), int64_t{4095}),
      al_sym("gen"),
      sexp(al_sym("shr"), al_sym("h"), int64_t{12})
    ),
    sexp(
      al_sym("hdr"),
      al_sym("ptr"),
      sexp(al_sym("i64->ptr"), sexp(al_sym("call"), "rt_w1d_sslot_hdr"))
    ),
    sexp(
      al_sym("$x2"),
      al_sym("tbl"),
      sexp(al_sym("load-acq"), al_sym("i64"), al_sym("hdr"), int64_t{8}),
      al_sym("hasc"),
      int64_t{0},
      al_sym("x64p"),
      int64_t{0}
    )
  ), sexp(
    al_sym("impl"),
    sexp(
      al_sym("x86-64"),
      sexp(
        al_sym("progn"),
        sexp(al_sym("$x10"), al_sym("hasc"), int64_t{1}, al_sym("x64p"), int64_t{1})
      )
    ),
    sexp(al_sym("aarch64"), sexp(al_sym("set!"), al_sym("hasc"), int64_t{1})),
    sexp(al_sym("portable"), sexp(al_sym("set!"), al_sym("hasc"), int64_t{0}))
  ), sexp(
    al_sym("$x14"),
    sexp(
      al_sym("or"),
      sexp(al_sym("<="), al_sym("gen"), int64_t{0}),
      sexp(al_sym("=="), al_sym("tbl"), int64_t{0})
    ),
    int64_t{-1}
  ), sexp(al_sym("let"), sexp(
    sexp(
      al_sym("sp"),
      al_sym("ptr"),
      sexp(
        al_sym("i64->ptr"),
        sexp(al_sym("+"), al_sym("tbl"), sexp(al_sym("shl"), al_sym("idx"), int64_t{7}))
      )
    )
  ), sexp(al_sym("if"), sexp(
    al_sym("and"),
    sexp(
      al_sym("or"),
      sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
      sexp(al_sym("=="), al_sym("suite"), int64_t{2})
    ),
    sexp(
      al_sym("and"),
      sexp(al_sym("!="), al_sym("hasc"), int64_t{0}),
      sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0})
    )
  ), sexp(al_sym("$x8"), sexp(
    al_sym("c0"),
    sexp(al_sym("load-acq"), al_sym("i64"), al_sym("hdr"), int64_t{32}),
    al_sym("ctbl"),
    sexp(
      al_sym("$x12"),
      al_sym("c0"),
      al_sym("c0"),
      sexp(al_sym("call"), "rt_w1d_sslot_gcm_table")
    )
  ), sexp(al_sym("$x12"), al_sym("ctbl"), sexp(
    al_sym("$x9"),
    sexp(al_sym("sh"), int64_t{0}, al_sym("st_p"), int64_t{1}, al_sym("k"), int64_t{0}),
    sexp(
      al_sym("impl"),
      sexp(al_sym("wasm32"), sexp(al_sym("progn"))),
      sexp(
        al_sym("portable"),
        sexp(
          al_sym("$x9"),
          sexp(al_sym("b"), sexp(al_sym("tc-load"), al_sym("base"))),
          sexp(
            al_sym("set!"),
            al_sym("sh"),
            sexp(
              al_sym("and"),
              sexp(
                al_sym("+"),
                sexp(al_sym("shr"), al_sym("b"), int64_t{14}),
                sexp(al_sym("shr"), al_sym("b"), int64_t{18})
              ),
              int64_t{15}
            )
          )
        ),
        sexp(
          al_sym("$x15"),
          sexp(
            al_sym("!="),
            sexp(al_sym("$x6"), sexp(al_sym("sym-addr"), "rt_multicore_active"), int64_t{0}),
            int64_t{0}
          ),
          al_sym("st_p"),
          int64_t{0}
        )
      )
    ),
    sexp(
      al_sym("$x9"),
      sexp(
        al_sym("sbase"),
        sexp(al_sym("+"), al_sym("ctbl"), sexp(al_sym("shl"), al_sym("sh"), int64_t{15}))
      ),
      sexp(
        al_sym("while"),
        sexp(al_sym("<"), al_sym("k"), int64_t{4}),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(
              al_sym("ep"),
              al_sym("i64"),
              sexp(
                al_sym("+"),
                al_sym("sbase"),
                sexp(
                  al_sym("shl"),
                  sexp(
                    al_sym("and"),
                    sexp(al_sym("+"), sexp(al_sym("+"), al_sym("h"), al_sym("calg")), al_sym("k")),
                    int64_t{15}
                  ),
                  int64_t{11}
                )
              )
            ),
            sexp(al_sym("e"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("ep")))
          ),
          sexp(
            al_sym("if"),
            sexp(
              al_sym("and"),
              sexp(
                al_sym("=="),
                sexp(al_sym("load-acq"), al_sym("i64"), al_sym("e"), int64_t{0}),
                al_sym("h")
              ),
              sexp(
                al_sym("and"),
                sexp(
                  al_sym("=="),
                  sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{8}),
                  al_sym("calg")
                ),
                sexp(
                  al_sym("and"),
                  sexp(
                    al_sym("=="),
                    sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{24}),
                    al_sym("fl")
                  ),
                  sexp(
                    al_sym("=="),
                    sexp(al_sym("load-acq"), al_sym("i64"), al_sym("e"), int64_t{16}),
                    int64_t{2}
                  )
                )
              )
            ),
            sexp(
              al_sym("$x12"),
              al_sym("st_p"),
              sexp(
                al_sym("if"),
                sexp(
                  al_sym("=="),
                  sexp(al_sym("load"), al_sym("i64"), al_sym("sp"), int64_t{0}),
                  al_sym("gen")
                ),
                sexp(
                  al_sym("progn"),
                  sexp(al_sym("$x3"), al_sym("info"), int64_t{0}, al_sym("ep"), int64_t{8}, int64_t{2}),
                  sexp(al_sym("ret"), int64_t{1})
                ),
                sexp(al_sym("ret"), int64_t{-1})
              ),
              sexp(
                al_sym("progn"),
                sexp(al_sym("call-void"), "rt_w1d_sslot_ent_lock", al_sym("e")),
                sexp(
                  al_sym("if"),
                  sexp(
                    al_sym("and"),
                    sexp(al_sym("=="), sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{0}), al_sym("h")),
                    sexp(al_sym("and"), sexp(al_sym("=="), sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{8}), al_sym("calg")), sexp(al_sym("and"), sexp(al_sym("=="), sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{24}), al_sym("fl")), sexp(al_sym("=="), sexp(al_sym("load-acq"), al_sym("i64"), al_sym("e"), int64_t{16}), int64_t{2})))
                  ),
                  sexp(
                    al_sym("if"),
                    sexp(al_sym("=="), sexp(al_sym("load-acq"), al_sym("i64"), al_sym("sp"), int64_t{0}), al_sym("gen")),
                    sexp(al_sym("progn"), sexp(al_sym("store"), al_sym("i64"), al_sym("e"), int64_t{32}, sexp(al_sym("+"), sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{32}), int64_t{1})), sexp(al_sym("call-void"), "rt_w1d_sslot_ent_unlock", al_sym("e")), sexp(al_sym("$x3"), al_sym("info"), int64_t{0}, al_sym("ep"), int64_t{8}, int64_t{2}), sexp(al_sym("ret"), int64_t{1})),
                    sexp(al_sym("progn"), sexp(al_sym("call-void"), "rt_w1d_sslot_ent_unlock", al_sym("e")), sexp(al_sym("ret"), int64_t{-1}))
                  )
                ),
                sexp(al_sym("call-void"), "rt_w1d_sslot_ent_unlock", al_sym("e"))
              )
            )
          )
        ),
        sexp(al_sym("$x23"), al_sym("k"), int64_t{1})
      ),
      sexp(
        al_sym("$x14"),
        sexp(
          al_sym("!="),
          sexp(al_sym("call"), "rt_w1d_sslot_meta_len", al_sym("h")),
          al_sym("want")
        ),
        int64_t{-1}
      ),
      sexp(al_sym("call-void"), "rt_w1d_sslot_mark_shard", al_sym("sh")),
      sexp(al_sym("set!"), al_sym("k"), int64_t{0}),
      sexp(
        al_sym("while"),
        sexp(al_sym("<"), al_sym("k"), int64_t{4}),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(
              al_sym("ep"),
              al_sym("i64"),
              sexp(
                al_sym("+"),
                al_sym("sbase"),
                sexp(
                  al_sym("shl"),
                  sexp(
                    al_sym("and"),
                    sexp(al_sym("+"), sexp(al_sym("+"), al_sym("h"), al_sym("calg")), al_sym("k")),
                    int64_t{15}
                  ),
                  int64_t{11}
                )
              )
            ),
            sexp(al_sym("e"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("ep")))
          ),
          sexp(
            al_sym("$x11"),
            sexp(
              al_sym("=="),
              sexp(al_sym("load-acq"), al_sym("i64"), al_sym("e"), int64_t{32}),
              int64_t{0}
            ),
            sexp(al_sym("call-void"), "rt_w1d_sslot_ent_lock", al_sym("e")),
            sexp(
              al_sym("$x13"),
              sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{32}),
              sexp(
                al_sym("$x9"),
                sexp(
                  al_sym("got"),
                  sexp(al_sym("call"), "rt_w1d_sslot_read", al_sym("h"), al_sym("rawbuf"))
                ),
                sexp(
                  al_sym("if"),
                  sexp(
                    al_sym("and"),
                    sexp(al_sym("=="), al_sym("got"), al_sym("want")),
                    sexp(al_sym("=="), sexp(al_sym("load-acq"), al_sym("i64"), al_sym("sp"), int64_t{0}), al_sym("gen"))
                  ),
                  sexp(
                    al_sym("progn"),
                    sexp(al_sym("$x12"), sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{16}), sexp(al_sym("call-void"), "rt_w1d_sslot_ent_zero", al_sym("e"))),
                    sexp(al_sym("$x3"), al_sym("e"), int64_t{8}, al_sym("calg"), int64_t{24}, al_sym("fl"), int64_t{32}, int64_t{1}),
                    sexp(al_sym("memcpy"), sexp(al_sym("ptr+"), al_sym("e"), int64_t{40}), sexp(al_sym("ptr+"), al_sym("rawbuf"), al_sym("kl")), int64_t{12}),
                    sexp(al_sym("if"), sexp(al_sym("or"), sexp(al_sym("=="), al_sym("suite"), int64_t{2}), sexp(al_sym("=="), al_sym("x64p"), int64_t{0})), sexp(al_sym("memcpy"), sexp(al_sym("ptr+"), al_sym("e"), int64_t{1600}), sexp(al_sym("ptr+"), al_sym("rawbuf"), sexp(al_sym("+"), al_sym("kl"), int64_t{12})), al_sym("kl"))),
                    sexp(al_sym("store-rel"), al_sym("i64"), al_sym("e"), int64_t{16}, int64_t{1}),
                    sexp(al_sym("store-rel"), al_sym("i64"), al_sym("e"), int64_t{0}, al_sym("h")),
                    sexp(al_sym("call-void"), "rt_w1d_sslot_ent_unlock", al_sym("e")),
                    sexp(al_sym("$x3"), al_sym("info"), int64_t{0}, al_sym("ep"), int64_t{8}, int64_t{1}, int64_t{16}, sexp(al_sym("ptr->i64"), al_sym("rawbuf"))),
                    sexp(al_sym("ret"), int64_t{1})
                  ),
                  sexp(
                    al_sym("progn"),
                    sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rawbuf"), int64_t{96}),
                    sexp(al_sym("call-void"), "rt_w1d_sslot_ent_unlock", al_sym("e")),
                    sexp(al_sym("ret"), int64_t{-1})
                  )
                )
              )
            ),
            sexp(al_sym("call-void"), "rt_w1d_sslot_ent_unlock", al_sym("e"))
          )
        ),
        sexp(al_sym("$x23"), al_sym("k"), int64_t{1})
      )
    )
  )))), sexp(
    al_sym("$x9"),
    sexp(
      al_sym("bp"),
      sexp(
        al_sym("call"),
        "rt_w1d_sslot_borrow",
        al_sym("h"),
        al_sym("want"),
        al_sym("rawbuf")
      )
    ),
    sexp(al_sym("$x14"), sexp(al_sym("=="), al_sym("bp"), int64_t{0}), int64_t{-1}),
    sexp(al_sym("store"), al_sym("i64"), al_sym("info"), int64_t{16}, al_sym("bp")),
    sexp(al_sym("ret"), int64_t{1})
  )))));
}

/// RFC 9001 Section 5 header protection (AES-128/256-ECB & ChaCha20), AEAD slow dispatch, and RFC 9000 App A.3 PN.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_quic_ops() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_sslot_quic_decode_pn",
      sexp(sexp(al_sym("$x7"), al_sym("largest"), al_sym("trunc_pn"), al_sym("pn_len"))),
      al_sym("i64"),
      sexp(
        al_sym("$x8"),
        sexp(
          al_sym("exp_pn"),
          sexp(al_sym("+"), al_sym("largest"), int64_t{1}),
          al_sym("pn_win"),
          sexp(al_sym("shl"), int64_t{1}, sexp(al_sym("shl"), al_sym("pn_len"), int64_t{3})),
          al_sym("pn_hwin"),
          sexp(al_sym("shr"), al_sym("pn_win"), int64_t{1}),
          al_sym("pn_mask"),
          sexp(al_sym("-"), al_sym("pn_win"), int64_t{1}),
          al_sym("lim"),
          sexp(al_sym("shl"), int64_t{1}, int64_t{62}),
          al_sym("cand"),
          sexp(
            al_sym("or"),
            sexp(
              al_sym("and"),
              al_sym("exp_pn"),
              sexp(al_sym("xor"), al_sym("pn_mask"), int64_t{-1})
            ),
            sexp(al_sym("and"), al_sym("trunc_pn"), al_sym("pn_mask"))
          )
        ),
        sexp(
          al_sym("$x14"),
          sexp(
            al_sym("and"),
            sexp(
              al_sym("<="),
              al_sym("cand"),
              sexp(al_sym("-"), al_sym("exp_pn"), al_sym("pn_hwin"))
            ),
            sexp(al_sym("<"), al_sym("cand"), sexp(al_sym("-"), al_sym("lim"), al_sym("pn_win")))
          ),
          sexp(al_sym("+"), al_sym("cand"), al_sym("pn_win"))
        ),
        sexp(
          al_sym("$x14"),
          sexp(
            al_sym("and"),
            sexp(
              al_sym(">"),
              al_sym("cand"),
              sexp(al_sym("+"), al_sym("exp_pn"), al_sym("pn_hwin"))
            ),
            sexp(al_sym(">="), al_sym("cand"), al_sym("pn_win"))
          ),
          sexp(al_sym("-"), al_sym("cand"), al_sym("pn_win"))
        ),
        sexp(al_sym("ret"), al_sym("cand"))
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sslot_quic_hp",
      sexp(
        sexp(
          al_sym("$x7"),
          al_sym("suite"),
          al_sym("fl"),
          al_sym("hpp"),
          al_sym("cep"),
          al_sym("cmode"),
          al_sym("samplep"),
          al_sym("maskp")
        )
      ),
      al_sym("->"),
      nullptr,
      sexp(al_sym("attrs"), al_sym("noguard")),
      sexp(
        al_sym("if"),
        sexp(
          al_sym("or"),
          sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
          sexp(al_sym("=="), al_sym("suite"), int64_t{2})
        ),
        sexp(
          al_sym("$x9"),
          sexp(al_sym("c5"), int64_t{0}),
          sexp(
            al_sym("impl"),
            sexp(al_sym("x86-64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
            sexp(al_sym("aarch64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
            sexp(al_sym("portable"), sexp(al_sym("set!"), al_sym("c5"), int64_t{0}))
          ),
          sexp(
            al_sym("if"),
            sexp(
              al_sym("and"),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0}),
              sexp(al_sym("!="), al_sym("c5"), int64_t{0}),
              sexp(al_sym("!="), al_sym("cep"), int64_t{0})
            ),
            sexp(
              al_sym("let"),
              sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{40}))),
              sexp(
                al_sym("$x3"),
                al_sym("ctx"),
                int64_t{0},
                al_sym("hpp"),
                int64_t{8},
                al_sym("samplep"),
                int64_t{16},
                al_sym("maskp"),
                int64_t{24},
                sexp(al_sym("+"), al_sym("cep"), int64_t{1536}),
                int64_t{32},
                al_sym("cmode")
              ),
              sexp(
                al_sym("if"),
                sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
                sexp(al_sym("call"), "rt_aead_aes128_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx"))),
                sexp(al_sym("call"), "rt_aead_aes256_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
              ),
              sexp(al_sym("ret"))
            )
          ),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("kp_use"),
              sexp(
                al_sym("if"),
                sexp(
                  al_sym("and"),
                  sexp(al_sym("!="), al_sym("cep"), int64_t{0}),
                  sexp(al_sym("=="), al_sym("cmode"), int64_t{2})
                ),
                sexp(al_sym("+"), al_sym("cep"), int64_t{1600}),
                al_sym("hpp")
              )
            ),
            sexp(
              al_sym("$x12"),
              sexp(al_sym("and"), al_sym("fl"), int64_t{2}),
              sexp(
                al_sym("let"),
                sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{40}))),
                sexp(
                  al_sym("$x3"),
                  al_sym("ctx"),
                  int64_t{0},
                  al_sym("kp_use"),
                  int64_t{8},
                  al_sym("samplep"),
                  int64_t{16},
                  al_sym("maskp"),
                  int64_t{24},
                  int64_t{0},
                  int64_t{32},
                  int64_t{0}
                ),
                sexp(
                  al_sym("if"),
                  sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
                  sexp(al_sym("call"), "rt_aead_aes128_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx"))),
                  sexp(al_sym("call"), "rt_aead_aes256_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
                )
              ),
              sexp(
                al_sym("progn"),
                sexp(
                  al_sym("call-void"),
                  "rt_w1d_aes_ecb_enc_sw_run",
                  al_sym("kp_use"),
                  sexp(
                    al_sym("if"),
                    sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
                    int64_t{10},
                    int64_t{14}
                  ),
                  al_sym("samplep"),
                  al_sym("maskp")
                ),
                sexp(al_sym("call-void"), "rt_w1d_aes_scrub_stack")
              )
            )
          ),
          sexp(al_sym("ret"))
        )
      ),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(
            al_sym("ctr"),
            al_sym("i64"),
            sexp(
              al_sym("zext"),
              al_sym("i64"),
              sexp(
                al_sym("load"),
                al_sym("i32"),
                sexp(al_sym("i64->ptr"), al_sym("samplep")),
                int64_t{0}
              )
            )
          ),
          sexp(al_sym("blk"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64}))
        ),
        sexp(
          al_sym("call-void"),
          "rt_w1d_chacha20_block_hw",
          al_sym("hpp"),
          sexp(al_sym("+"), al_sym("samplep"), int64_t{4}),
          al_sym("ctr"),
          sexp(al_sym("ptr->i64"), al_sym("blk")),
          al_sym("fl")
        ),
        sexp(
          al_sym("store"),
          al_sym("i64"),
          sexp(al_sym("i64->ptr"), al_sym("maskp")),
          int64_t{0},
          sexp(al_sym("load"), al_sym("i64"), al_sym("blk"), int64_t{0})
        ),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("blk"), int64_t{64})
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sslot_quic_aead",
      sexp(
        sexp(
          al_sym("$x7"),
          al_sym("suite"),
          al_sym("fl"),
          al_sym("kp"),
          al_sym("cep"),
          al_sym("cmode"),
          al_sym("np"),
          al_sym("ap"),
          al_sym("alen"),
          al_sym("ip"),
          al_sym("plen"),
          al_sym("op"),
          al_sym("tagp"),
          al_sym("isdec")
        )
      ),
      al_sym("i64"),
      sexp(
        al_sym("if"),
        sexp(
          al_sym("or"),
          sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
          sexp(al_sym("=="), al_sym("suite"), int64_t{2})
        ),
        sexp(
          al_sym("let"),
          sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{112}))),
          sexp(
            al_sym("$x3"),
            al_sym("ctx"),
            int64_t{0},
            al_sym("kp"),
            int64_t{8},
            al_sym("np"),
            int64_t{16},
            al_sym("ap"),
            int64_t{24},
            al_sym("alen"),
            int64_t{32},
            al_sym("ip"),
            int64_t{40},
            al_sym("plen"),
            int64_t{48},
            al_sym("op"),
            int64_t{56},
            al_sym("tagp"),
            int64_t{64},
            al_sym("isdec"),
            int64_t{72},
            al_sym("fl"),
            int64_t{80},
            int64_t{12},
            int64_t{88},
            al_sym("cep"),
            int64_t{96},
            al_sym("cmode"),
            int64_t{104},
            int64_t{0}
          ),
          sexp(
            al_sym("$x12"),
            sexp(al_sym("and"), al_sym("fl"), int64_t{2}),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
              sexp(
                al_sym("ret"),
                sexp(al_sym("call"), "rt_aead_aes128_gcm_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
              ),
              sexp(
                al_sym("ret"),
                sexp(al_sym("call"), "rt_aead_aes256_gcm_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
              )
            ),
            sexp(
              al_sym("ret"),
              sexp(
                al_sym("call"),
                "rt_w1d_aes_gcm_sw",
                al_sym("ctx"),
                sexp(
                  al_sym("if"),
                  sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
                  int64_t{10},
                  int64_t{14}
                )
              )
            )
          )
        )
      ),
      sexp(
        al_sym("$x12"),
        sexp(al_sym("and"), al_sym("fl"), int64_t{68}),
        sexp(
          al_sym("let"),
          sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{88}))),
          sexp(
            al_sym("call-void"),
            "rt_w1d_cc_ctx_init",
            al_sym("ctx"),
            al_sym("kp"),
            al_sym("np"),
            al_sym("ap"),
            al_sym("alen")
          ),
          sexp(
            al_sym("ret"),
            sexp(
              al_sym("call"),
              "rt_w1d_cc_aead_hw",
              al_sym("ctx"),
              al_sym("ip"),
              al_sym("plen"),
              al_sym("op"),
              al_sym("isdec")
            )
          )
        )
      ),
      sexp(
        al_sym("let"),
        sexp(
          sexp(al_sym("otk"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64})),
          sexp(al_sym("ok"), al_sym("i64"), int64_t{0})
        ),
        sexp(
          al_sym("call-void"),
          "rt_w1d_chacha20_block_sw",
          al_sym("kp"),
          al_sym("np"),
          int64_t{0},
          al_sym("otk")
        ),
        sexp(
          al_sym("$x13"),
          al_sym("isdec"),
          sexp(
            al_sym("progn"),
            sexp(
              al_sym("if"),
              sexp(al_sym(">"), al_sym("plen"), int64_t{0}),
              sexp(
                al_sym("call-void"),
                "rt_w1d_chacha20_xor_sw",
                al_sym("kp"),
                al_sym("np"),
                int64_t{1},
                al_sym("ip"),
                al_sym("plen"),
                al_sym("op")
              )
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_poly1305_aead",
              al_sym("otk"),
              al_sym("ap"),
              al_sym("alen"),
              al_sym("op"),
              al_sym("plen"),
              al_sym("tagp")
            ),
            sexp(al_sym("set!"), al_sym("ok"), int64_t{1})
          ),
          sexp(
            al_sym("let"),
            sexp(sexp(al_sym("tag"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16}))),
            sexp(
              al_sym("call-void"),
              "rt_w1d_poly1305_aead",
              al_sym("otk"),
              al_sym("ap"),
              al_sym("alen"),
              al_sym("ip"),
              al_sym("plen"),
              sexp(al_sym("ptr->i64"), al_sym("tag"))
            ),
            sexp(
              al_sym("$x11"),
              sexp(
                al_sym("=="),
                sexp(
                  al_sym("call"),
                  "rt_w1d_aead_tag_eq",
                  sexp(al_sym("ptr->i64"), al_sym("tag")),
                  al_sym("tagp")
                ),
                int64_t{1}
              ),
              sexp(
                al_sym("if"),
                sexp(al_sym(">"), al_sym("plen"), int64_t{0}),
                sexp(
                  al_sym("call-void"),
                  "rt_w1d_chacha20_xor_sw",
                  al_sym("kp"),
                  al_sym("np"),
                  int64_t{1},
                  al_sym("ip"),
                  al_sym("plen"),
                  al_sym("op")
                )
              ),
              sexp(al_sym("set!"), al_sym("ok"), int64_t{1})
            ),
            sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("tag"), int64_t{16})
          )
        ),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("otk"), int64_t{64}),
        sexp(al_sym("ret"), al_sym("ok"))
      )
    )
  );
}

/// Raw-pointer QUIC v1 packet seal executor (`rt_w1d_sslot_quic_seal_exec`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_quic_seal_exec() {
  return sexp(sexp(al_sym("routine"), "rt_w1d_sslot_quic_seal_exec", sexp(
    sexp(
      al_sym("$x7"),
      al_sym("suite"),
      al_sym("h"),
      al_sym("pn"),
      al_sym("pn_off"),
      al_sym("pn_len"),
      al_sym("ip"),
      al_sym("pt_len"),
      al_sym("op")
    )
  ), al_sym("->"), sexp(al_sym("i64")), sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")), sexp(al_sym("let*"), sexp(
    sexp(al_sym("fl"), al_sym("i64"), sexp(al_sym("call"), "rt_w1d_aead_hw_flags")),
    sexp(al_sym("rawbuf"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{96})),
    sexp(al_sym("info"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{24})),
    sexp(
      al_sym("acq"),
      al_sym("i64"),
      sexp(
        al_sym("call"),
        "rt_w1d_sslot_quic_acquire",
        al_sym("h"),
        al_sym("suite"),
        al_sym("fl"),
        al_sym("rawbuf"),
        al_sym("info")
      )
    )
  ), sexp(al_sym("$x14"), sexp(al_sym("<"), al_sym("acq"), int64_t{0}), int64_t{-1}), sexp(
    al_sym("let*"),
    sexp(
      sexp(
        al_sym("$x2"),
        al_sym("cep"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{0}),
        al_sym("cmode"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{8}),
        al_sym("basep"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{16}),
        al_sym("kl"),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
          int64_t{16},
          int64_t{32}
        ),
        al_sym("kp"),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("cmode"), int64_t{2}),
          int64_t{0},
          al_sym("basep")
        ),
        al_sym("ivp"),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("cmode"), int64_t{2}),
          sexp(al_sym("+"), al_sym("cep"), int64_t{40}),
          sexp(al_sym("+"), al_sym("basep"), al_sym("kl"))
        ),
        al_sym("hpp"),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("cmode"), int64_t{2}),
          sexp(al_sym("+"), al_sym("cep"), int64_t{1600}),
          sexp(al_sym("+"), al_sym("basep"), sexp(al_sym("+"), al_sym("kl"), int64_t{12}))
        ),
        al_sym("hdr_len"),
        sexp(al_sym("+"), al_sym("pn_off"), al_sym("pn_len"))
      ),
      sexp(al_sym("optr"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("op"))),
      sexp(al_sym("iv"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("ivp"))),
      sexp(
        al_sym("b0"),
        al_sym("i64"),
        sexp(
          al_sym("or"),
          sexp(al_sym("and"), sexp(al_sym("$x5"), al_sym("optr"), int64_t{0}), int64_t{252}),
          sexp(al_sym("-"), al_sym("pn_len"), int64_t{1})
        )
      ),
      sexp(al_sym("nonce"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
      sexp(al_sym("mask"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
      sexp(al_sym("$x2"), al_sym("ok"), int64_t{0}, al_sym("mc"), int64_t{0})
    ),
    sexp(al_sym("$x4"), al_sym("optr"), int64_t{0}, al_sym("b0")),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), al_sym("pn_len"), int64_t{4}),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("op"), al_sym("pn_off"))),
        int64_t{0},
        sexp(al_sym("bswap32"), sexp(al_sym("trunc"), al_sym("i32"), al_sym("pn")))
      ),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("j"), int64_t{0}),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("j"), al_sym("pn_len")),
          sexp(
            al_sym("$x4"),
            sexp(
              al_sym("i64->ptr"),
              sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("pn_off"), al_sym("j")))
            ),
            int64_t{0},
            sexp(
              al_sym("and"),
              sexp(
                al_sym("shr"),
                al_sym("pn"),
                sexp(
                  al_sym("shl"),
                  sexp(al_sym("-"), sexp(al_sym("-"), al_sym("pn_len"), int64_t{1}), al_sym("j")),
                  int64_t{3}
                )
              ),
              int64_t{255}
            )
          ),
          sexp(al_sym("$x23"), al_sym("j"), int64_t{1})
        )
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("nonce"),
      int64_t{0},
      sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{0})
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("nonce"),
      int64_t{4},
      sexp(
        al_sym("trunc"),
        al_sym("i32"),
        sexp(
          al_sym("xor"),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{4})
          ),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(
              al_sym("bswap32"),
              sexp(al_sym("trunc"), al_sym("i32"), sexp(al_sym("shr"), al_sym("pn"), int64_t{32}))
            )
          )
        )
      )
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("nonce"),
      int64_t{8},
      sexp(
        al_sym("trunc"),
        al_sym("i32"),
        sexp(
          al_sym("xor"),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{8})
          ),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("bswap32"), sexp(al_sym("trunc"), al_sym("i32"), al_sym("pn")))
          )
        )
      )
    ),
    sexp(
      al_sym("if"),
      sexp(
        al_sym("and"),
        sexp(
          al_sym("or"),
          sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
          sexp(al_sym("=="), al_sym("suite"), int64_t{2})
        ),
        sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0})
      ),
      sexp(
        al_sym("let"),
        sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{112}))),
        sexp(
          al_sym("$x3"),
          al_sym("ctx"),
          int64_t{0},
          al_sym("kp"),
          int64_t{8},
          sexp(al_sym("ptr->i64"), al_sym("nonce")),
          int64_t{16},
          al_sym("op"),
          int64_t{24},
          al_sym("hdr_len"),
          int64_t{32},
          al_sym("ip"),
          int64_t{40},
          al_sym("pt_len"),
          int64_t{48},
          sexp(al_sym("+"), al_sym("op"), al_sym("hdr_len")),
          int64_t{56},
          sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("hdr_len"), al_sym("pt_len"))),
          int64_t{64},
          int64_t{0},
          int64_t{72},
          al_sym("fl"),
          int64_t{80},
          int64_t{12},
          int64_t{88},
          al_sym("cep"),
          int64_t{96},
          al_sym("cmode"),
          int64_t{104},
          int64_t{0}
        ),
        sexp(
          al_sym("set!"),
          al_sym("ok"),
          sexp(
            al_sym("call"),
            "rt_w1d_aes_gcm_hw_cached",
            al_sym("ctx"),
            al_sym("suite"),
            al_sym("cmode"),
            al_sym("pt_len")
          )
        )
      ),
      sexp(
        al_sym("set!"),
        al_sym("ok"),
        sexp(
          al_sym("call"),
          "rt_w1d_sslot_quic_aead",
          al_sym("suite"),
          al_sym("fl"),
          al_sym("kp"),
          al_sym("cep"),
          al_sym("cmode"),
          sexp(al_sym("ptr->i64"), al_sym("nonce")),
          al_sym("op"),
          al_sym("hdr_len"),
          al_sym("ip"),
          al_sym("pt_len"),
          sexp(al_sym("+"), al_sym("op"), al_sym("hdr_len")),
          sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("hdr_len"), al_sym("pt_len"))),
          int64_t{0}
        )
      )
    ),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), al_sym("ok"), int64_t{1}),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("b0_mask"),
          sexp(
            al_sym("-"),
            int64_t{31},
            sexp(al_sym("and"), sexp(al_sym("shr"), al_sym("b0"), int64_t{3}), int64_t{16})
          ),
          al_sym("c5"),
          int64_t{0}
        ),
        sexp(
          al_sym("impl"),
          sexp(al_sym("x86-64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
          sexp(al_sym("aarch64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
          sexp(al_sym("portable"), sexp(al_sym("set!"), al_sym("c5"), int64_t{0}))
        ),
        sexp(
          al_sym("if"),
          sexp(
            al_sym("and"),
            sexp(
              al_sym("or"),
              sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
              sexp(al_sym("=="), al_sym("suite"), int64_t{2})
            ),
            sexp(
              al_sym("and"),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0}),
              sexp(
                al_sym("and"),
                sexp(al_sym("!="), al_sym("c5"), int64_t{0}),
                sexp(al_sym("!="), al_sym("cep"), int64_t{0})
              )
            )
          ),
          sexp(
            al_sym("let"),
            sexp(sexp(al_sym("ectx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{40}))),
            sexp(
              al_sym("$x3"),
              al_sym("ectx"),
              int64_t{0},
              al_sym("hpp"),
              int64_t{8},
              sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("pn_off"), int64_t{4})),
              int64_t{16},
              sexp(al_sym("ptr->i64"), al_sym("mask")),
              int64_t{24},
              sexp(al_sym("+"), al_sym("cep"), int64_t{1536}),
              int64_t{32},
              al_sym("cmode")
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
              sexp(al_sym("call"), "rt_aead_aes128_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ectx"))),
              sexp(al_sym("call"), "rt_aead_aes256_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ectx")))
            )
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sslot_quic_hp",
            al_sym("suite"),
            al_sym("fl"),
            al_sym("hpp"),
            al_sym("cep"),
            al_sym("cmode"),
            sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("pn_off"), int64_t{4})),
            sexp(al_sym("ptr->i64"), al_sym("mask"))
          )
        ),
        sexp(
          al_sym("$x4"),
          al_sym("optr"),
          int64_t{0},
          sexp(
            al_sym("xor"),
            al_sym("b0"),
            sexp(al_sym("and"), sexp(al_sym("$x5"), al_sym("mask"), int64_t{0}), al_sym("b0_mask"))
          )
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("pn_len"), int64_t{4}),
          sexp(
            al_sym("let"),
            sexp(
              sexp(
                al_sym("pptr"),
                al_sym("ptr"),
                sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("op"), al_sym("pn_off")))
              )
            ),
            sexp(
              al_sym("store"),
              al_sym("i32"),
              al_sym("pptr"),
              int64_t{0},
              sexp(
                al_sym("trunc"),
                al_sym("i32"),
                sexp(
                  al_sym("xor"),
                  sexp(
                    al_sym("zext"),
                    al_sym("i64"),
                    sexp(al_sym("load"), al_sym("i32"), al_sym("pptr"), int64_t{0})
                  ),
                  sexp(
                    al_sym("zext"),
                    al_sym("i64"),
                    sexp(al_sym("load"), al_sym("i32"), al_sym("mask"), int64_t{1})
                  )
                )
              )
            )
          ),
          sexp(
            al_sym("$x9"),
            sexp(al_sym("j"), int64_t{0}),
            sexp(
              al_sym("while"),
              sexp(al_sym("<"), al_sym("j"), al_sym("pn_len")),
              sexp(
                al_sym("let*"),
                sexp(
                  sexp(
                    al_sym("pptr"),
                    al_sym("ptr"),
                    sexp(
                      al_sym("i64->ptr"),
                      sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("pn_off"), al_sym("j")))
                    )
                  ),
                  sexp(al_sym("cur"), al_sym("i64"), sexp(al_sym("$x5"), al_sym("pptr"), int64_t{0}))
                ),
                sexp(
                  al_sym("$x4"),
                  al_sym("pptr"),
                  int64_t{0},
                  sexp(
                    al_sym("xor"),
                    al_sym("cur"),
                    sexp(al_sym("$x5"), al_sym("mask"), sexp(al_sym("+"), int64_t{1}, al_sym("j")))
                  )
                )
              ),
              sexp(al_sym("$x23"), al_sym("j"), int64_t{1})
            )
          )
        )
      )
    ),
    sexp(
      al_sym("impl"),
      sexp(al_sym("wasm32"), sexp(al_sym("progn"))),
      sexp(
        al_sym("portable"),
        sexp(
          al_sym("set!"),
          al_sym("mc"),
          sexp(al_sym("$x6"), sexp(al_sym("sym-addr"), "rt_multicore_active"), int64_t{0})
        )
      )
    ),
    sexp(
      al_sym("if"),
      sexp(
        al_sym("and"),
        sexp(al_sym("!="), al_sym("cep"), int64_t{0}),
        sexp(
          al_sym("or"),
          sexp(al_sym("!="), al_sym("cmode"), int64_t{2}),
          sexp(al_sym("!="), al_sym("mc"), int64_t{0})
        )
      ),
      sexp(
        al_sym("if"),
        sexp(
          al_sym("and"),
          sexp(al_sym("=="), al_sym("cmode"), int64_t{1}),
          sexp(al_sym("!="), al_sym("ok"), int64_t{1})
        ),
        sexp(al_sym("call-void"), "rt_w1d_sslot_gcm_abort", al_sym("cep")),
        sexp(al_sym("call-void"), "rt_w1d_sslot_gcm_release", al_sym("cep"), al_sym("cmode"))
      )
    ),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), al_sym("basep"), sexp(al_sym("ptr->i64"), al_sym("rawbuf"))),
      sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rawbuf"), int64_t{96})
    ),
    sexp(al_sym("store-rel"), al_sym("i64"), al_sym("nonce"), int64_t{0}, int64_t{0}),
    sexp(al_sym("store-rel"), al_sym("i64"), al_sym("nonce"), int64_t{8}, int64_t{0}),
    sexp(al_sym("store-rel"), al_sym("i64"), al_sym("mask"), int64_t{0}, int64_t{0}),
    sexp(al_sym("store-rel"), al_sym("i64"), al_sym("mask"), int64_t{8}, int64_t{0}),
    sexp(al_sym("ret"), al_sym("ok"))
  ))));
}

/// Zero-allocation QUIC v1 packet seal builtin entrypoints (`secret-slot-quic-1rtt-seal-into`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_quic_seal_into() {
  return sexp(sexp(al_sym("routine"), "rt_w1d_sslot_quic_seal_into", sexp(
    sexp(al_sym("affine"), al_sym("i64")),
    sexp(al_sym("pkt"), al_sym("val")),
    sexp(al_sym("suitev"), al_sym("val")),
    sexp(al_sym("hv"), al_sym("val")),
    sexp(al_sym("pnv"), al_sym("val")),
    sexp(al_sym("pnoffv"), al_sym("val")),
    sexp(al_sym("pnlenv"), al_sym("val")),
    sexp(al_sym("pt"), al_sym("val")),
    sexp(al_sym("ptlenv"), al_sym("val"))
  ), al_sym("->"), sexp(al_sym("val")), sexp(al_sym("$x9"), sexp(
    al_sym("dw"),
    sexp(al_sym("val->i64"), al_sym("pkt")),
    al_sym("sw"),
    sexp(al_sym("val->i64"), al_sym("pt")),
    al_sym("ws"),
    sexp(al_sym("val->i64"), al_sym("suitev")),
    al_sym("wh"),
    sexp(al_sym("val->i64"), al_sym("hv")),
    al_sym("wo"),
    sexp(al_sym("val->i64"), al_sym("pnoffv")),
    al_sym("wl"),
    sexp(al_sym("val->i64"), al_sym("pnlenv")),
    al_sym("wpl"),
    sexp(al_sym("val->i64"), al_sym("ptlenv"))
  ), sexp(
    al_sym("$x16"),
    sexp(al_sym("!="), sexp(al_sym("and"), al_sym("dw"), int64_t{7}), int64_t{5}),
    "rt_w1d_err_not_u8v_val",
    al_sym("dw")
  ), sexp(
    al_sym("$x16"),
    sexp(
      al_sym("!="),
      sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("dw"), int64_t{-5}), int64_t{248}),
      int64_t{248}
    ),
    "rt_w1d_err_not_u8v_val",
    al_sym("dw")
  ), sexp(
    al_sym("$x16"),
    sexp(al_sym("!="), sexp(al_sym("and"), al_sym("sw"), int64_t{7}), int64_t{5}),
    "rt_w1d_err_not_u8v_val",
    al_sym("sw")
  ), sexp(
    al_sym("$x16"),
    sexp(
      al_sym("!="),
      sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("sw"), int64_t{-5}), int64_t{248}),
      int64_t{248}
    ),
    "rt_w1d_err_not_u8v_val",
    al_sym("sw")
  ), sexp(
    al_sym("$x11"),
    sexp(
      al_sym("!="),
      sexp(
        al_sym("and"),
        sexp(
          al_sym("or"),
          sexp(al_sym("or"), al_sym("ws"), al_sym("wh")),
          sexp(al_sym("or"), sexp(al_sym("or"), al_sym("wo"), al_sym("wl")), al_sym("wpl"))
        ),
        int64_t{7}
      ),
      int64_t{0}
    ),
    sexp(al_sym("call-void"), "rt_err_not_num"),
    sexp(al_sym("ret"), sexp(nullptr))
  ), sexp(
    al_sym("$x8"),
    sexp(
      al_sym("pn"),
      sexp(al_sym("call"), "rt_w1d_val_to_i64", al_sym("pnv")),
      al_sym("suite"),
      sexp(al_sym("sar"), al_sym("ws"), int64_t{3}),
      al_sym("h"),
      sexp(al_sym("sar"), al_sym("wh"), int64_t{3}),
      al_sym("pn_off"),
      sexp(al_sym("sar"), al_sym("wo"), int64_t{3}),
      al_sym("pn_len"),
      sexp(al_sym("sar"), al_sym("wl"), int64_t{3}),
      al_sym("pt_len"),
      sexp(al_sym("sar"), al_sym("wpl"), int64_t{3}),
      al_sym("dlen"),
      sexp(al_sym("$x6"), al_sym("dw"), int64_t{3}),
      al_sym("srclen"),
      sexp(al_sym("$x6"), al_sym("sw"), int64_t{3}),
      al_sym("same"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("dw"), al_sym("sw")),
        int64_t{1},
        int64_t{0}
      ),
      al_sym("u32lim"),
      sexp(al_sym("shl"), int64_t{1}, int64_t{32})
    ),
    sexp(
      al_sym("$x11"),
      sexp(
        al_sym("or"),
        sexp(al_sym("<"), al_sym("suite"), int64_t{1}),
        sexp(al_sym(">"), al_sym("suite"), int64_t{3}),
        sexp(al_sym("<"), al_sym("pn"), int64_t{0}),
        sexp(al_sym(">="), al_sym("pn"), sexp(al_sym("shl"), int64_t{1}, int64_t{62}))
      ),
      sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
      sexp(al_sym("ret"), sexp(nullptr))
    ),
    sexp(
      al_sym("$x16"),
      sexp(
        al_sym("or"),
        sexp(al_sym("<"), al_sym("pn_off"), int64_t{1}),
        sexp(al_sym("<"), al_sym("pn_len"), int64_t{1}),
        sexp(al_sym(">"), al_sym("pn_len"), int64_t{4}),
        sexp(al_sym("<"), al_sym("pt_len"), int64_t{0}),
        sexp(al_sym("<"), sexp(al_sym("+"), al_sym("pn_len"), al_sym("pt_len")), int64_t{4})
      ),
      "rt_prim_oob_val"
    ),
    sexp(
      al_sym("if"),
      sexp(
        al_sym("or"),
        sexp(al_sym(">="), al_sym("pt_len"), al_sym("u32lim")),
        sexp(al_sym(">"), al_sym("pn_off"), sexp(al_sym("-"), al_sym("dlen"), al_sym("pn_len")))
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym(">="), al_sym("pt_len"), al_sym("u32lim")),
        sexp(
          al_sym("progn"),
          sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_aead_too_long")),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(al_sym("tailcall"), "rt_prim_oob_val")
      )
    ),
    sexp(
      al_sym("$x9"),
      sexp(al_sym("hdr_len"), sexp(al_sym("+"), al_sym("pn_off"), al_sym("pn_len"))),
      sexp(
        al_sym("$x11"),
        sexp(al_sym(">="), al_sym("hdr_len"), al_sym("u32lim")),
        sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_aead_too_long")),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(
        al_sym("$x16"),
        sexp(
          al_sym("or"),
          sexp(al_sym("<"), sexp(al_sym("-"), al_sym("dlen"), al_sym("hdr_len")), int64_t{16}),
          sexp(
            al_sym(">"),
            al_sym("pt_len"),
            sexp(al_sym("-"), sexp(al_sym("-"), al_sym("dlen"), al_sym("hdr_len")), int64_t{16})
          )
        ),
        "rt_prim_oob_val"
      ),
      sexp(
        al_sym("$x13"),
        al_sym("same"),
        sexp(
          al_sym("$x16"),
          sexp(al_sym(">"), al_sym("pt_len"), al_sym("srclen")),
          "rt_prim_oob_val"
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym(">"),
            al_sym("pt_len"),
            sexp(al_sym("-"), al_sym("srclen"), al_sym("hdr_len"))
          ),
          "rt_prim_oob_val"
        )
      ),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("sb"),
          sexp(al_sym("tc-load"), al_sym("sandbox")),
          al_sym("reuse"),
          int64_t{0},
          al_sym("obj"),
          int64_t{0},
          al_sym("dobj"),
          sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("pkt")), int64_t{5})
        ),
        sexp(
          al_sym("$x15"),
          sexp(
            al_sym("and"),
            sexp(al_sym("!="), al_sym("affine"), int64_t{0}),
            sexp(al_sym("!="), al_sym("sb"), int64_t{2}),
            sexp(
              al_sym("or"),
              sexp(
                al_sym("and"),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("arena-base")), int64_t{0}),
                sexp(
                  al_sym("and"),
                  sexp(al_sym("u>="), al_sym("dobj"), sexp(al_sym("tc-load"), al_sym("nursery-start"))),
                  sexp(al_sym("u<"), al_sym("dobj"), sexp(al_sym("tc-load"), al_sym("nursery-end")))
                )
              ),
              sexp(
                al_sym("=="),
                sexp(al_sym("call"), "rt_w1d_vec_writable", al_sym("dobj")),
                int64_t{1}
              )
            )
          ),
          al_sym("reuse"),
          int64_t{1}
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("sb"), int64_t{2}),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sb_charge",
            sexp(
              al_sym("+"),
              sexp(
                al_sym("+"),
                int64_t{2},
                sexp(al_sym("shr"), sexp(al_sym("+"), al_sym("hdr_len"), al_sym("pt_len")), int64_t{4})
              ),
              sexp(
                al_sym("$x13"),
                al_sym("reuse"),
                sexp(
                  al_sym("shr"),
                  sexp(al_sym("and"), sexp(al_sym("+"), al_sym("dlen"), int64_t{23}), int64_t{-8}),
                  int64_t{6}
                ),
                int64_t{0}
              )
            )
          )
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("reuse"), int64_t{1}),
          sexp(
            al_sym("set!"),
            al_sym("obj"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("pkt")), int64_t{5})
          ),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("total"),
              sexp(al_sym("and"), sexp(al_sym("+"), al_sym("dlen"), int64_t{23}), int64_t{-8})
            ),
            sexp(al_sym("set!"), al_sym("obj"), sexp(al_sym("call"), "rt_alloc", al_sym("total"))),
            sexp(
              al_sym("$x9"),
              sexp(
                al_sym("dsrc"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("pkt")), int64_t{5})
              ),
              sexp(
                al_sym("memcpy"),
                sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("obj"), int64_t{8})),
                sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("dsrc"), int64_t{8})),
                sexp(al_sym("-"), al_sym("total"), int64_t{8})
              ),
              sexp(
                al_sym("store"),
                al_sym("i64"),
                sexp(al_sym("i64->ptr"), al_sym("obj")),
                int64_t{0},
                sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("dsrc"), int64_t{0}), int64_t{-5})
              )
            )
          )
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(
              al_sym("res"),
              al_sym("val"),
              sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("obj"), int64_t{5}))
            ),
            sexp(
              al_sym("$x2"),
              al_sym("ip"),
              sexp(
                al_sym("+"),
                sexp(al_sym("+"), sexp(al_sym("val->i64"), al_sym("pt")), int64_t{11}),
                sexp(
                  al_sym("if"),
                  sexp(al_sym("=="), al_sym("same"), int64_t{1}),
                  al_sym("hdr_len"),
                  int64_t{0}
                )
              ),
              al_sym("op"),
              sexp(al_sym("+"), sexp(al_sym("val->i64"), al_sym("res")), int64_t{11}),
              al_sym("rc"),
              sexp(
                al_sym("call"),
                "rt_w1d_sslot_quic_seal_exec",
                al_sym("suite"),
                al_sym("h"),
                al_sym("pn"),
                al_sym("pn_off"),
                al_sym("pn_len"),
                al_sym("ip"),
                al_sym("pt_len"),
                al_sym("op")
              )
            )
          ),
          sexp(
            al_sym("$x11"),
            sexp(al_sym("!="), al_sym("rc"), int64_t{1}),
            sexp(
              al_sym("$x13"),
              al_sym("rc"),
              sexp(
                al_sym("call-void"),
                "rt_w1d_sslot_zero_bytes",
                sexp(al_sym("i64->ptr"), al_sym("op")),
                sexp(al_sym("+"), al_sym("hdr_len"), sexp(al_sym("+"), al_sym("pt_len"), int64_t{16}))
              )
            ),
            sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(al_sym("ret"), al_sym("res"))
        )
      )
    )
  ))), sexp(
    al_sym("routine"),
    "rt_b_secret_slot_quic_1rtt_seal_into",
    sexp(
      sexp(al_sym("pkt"), al_sym("val")),
      sexp(al_sym("suite"), al_sym("val")),
      sexp(al_sym("h"), al_sym("val")),
      sexp(al_sym("pn"), al_sym("val")),
      sexp(al_sym("pnoff"), al_sym("val")),
      sexp(al_sym("pnlen"), al_sym("val")),
      sexp(al_sym("pt"), al_sym("val")),
      sexp(al_sym("ptlen"), al_sym("val"))
    ),
    al_sym("val"),
    sexp(
      al_sym("tailcall"),
      "rt_w1d_sslot_quic_seal_into",
      int64_t{0},
      al_sym("pkt"),
      al_sym("suite"),
      al_sym("h"),
      al_sym("pn"),
      al_sym("pnoff"),
      al_sym("pnlen"),
      al_sym("pt"),
      al_sym("ptlen")
    )
  ), sexp(
    al_sym("routine"),
    "rt_fbip_secret_slot_quic_1rtt_seal_into",
    sexp(
      sexp(al_sym("pkt"), al_sym("val")),
      sexp(al_sym("suite"), al_sym("val")),
      sexp(al_sym("h"), al_sym("val")),
      sexp(al_sym("pn"), al_sym("val")),
      sexp(al_sym("pnoff"), al_sym("val")),
      sexp(al_sym("pnlen"), al_sym("val")),
      sexp(al_sym("pt"), al_sym("val")),
      sexp(al_sym("ptlen"), al_sym("val"))
    ),
    al_sym("val"),
    sexp(
      al_sym("tailcall"),
      "rt_w1d_sslot_quic_seal_into",
      int64_t{1},
      al_sym("pkt"),
      al_sym("suite"),
      al_sym("h"),
      al_sym("pn"),
      al_sym("pnoff"),
      al_sym("pnlen"),
      al_sym("pt"),
      al_sym("ptlen")
    )
  ));
}

/// Raw-pointer QUIC v1 packet open executor (`rt_w1d_sslot_quic_open_exec`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_quic_open_exec() {
  return sexp(sexp(al_sym("routine"), "rt_w1d_sslot_quic_open_exec", sexp(
    sexp(
      al_sym("$x7"),
      al_sym("suite"),
      al_sym("h"),
      al_sym("largest"),
      al_sym("pn_off"),
      al_sym("sp"),
      al_sym("op"),
      al_sym("pkt_len")
    )
  ), al_sym("->"), sexp(al_sym("i64")), sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")), sexp(al_sym("let*"), sexp(
    sexp(al_sym("fl"), al_sym("i64"), sexp(al_sym("call"), "rt_w1d_aead_hw_flags")),
    sexp(al_sym("rawbuf"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{96})),
    sexp(al_sym("info"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{24})),
    sexp(
      al_sym("acq"),
      al_sym("i64"),
      sexp(
        al_sym("call"),
        "rt_w1d_sslot_quic_acquire",
        al_sym("h"),
        al_sym("suite"),
        al_sym("fl"),
        al_sym("rawbuf"),
        al_sym("info")
      )
    )
  ), sexp(al_sym("$x14"), sexp(al_sym("<"), al_sym("acq"), int64_t{0}), int64_t{-1}), sexp(al_sym("let*"), sexp(
    sexp(
      al_sym("$x2"),
      al_sym("cep"),
      sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{0}),
      al_sym("cmode"),
      sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{8}),
      al_sym("basep"),
      sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{16}),
      al_sym("kl"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
        int64_t{16},
        int64_t{32}
      ),
      al_sym("kp"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("cmode"), int64_t{2}),
        int64_t{0},
        al_sym("basep")
      ),
      al_sym("ivp"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("cmode"), int64_t{2}),
        sexp(al_sym("+"), al_sym("cep"), int64_t{40}),
        sexp(al_sym("+"), al_sym("basep"), al_sym("kl"))
      ),
      al_sym("hpp"),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("cmode"), int64_t{2}),
        sexp(al_sym("+"), al_sym("cep"), int64_t{1600}),
        sexp(al_sym("+"), al_sym("basep"), sexp(al_sym("+"), al_sym("kl"), int64_t{12}))
      )
    ),
    sexp(al_sym("nonce"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
    sexp(al_sym("mask"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
    sexp(al_sym("sptr"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("sp"))),
    sexp(al_sym("optr"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("op"))),
    sexp(al_sym("iv"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("ivp"))),
    sexp(al_sym("c5"), al_sym("i64"), int64_t{0})
  ), sexp(
    al_sym("impl"),
    sexp(al_sym("x86-64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
    sexp(al_sym("aarch64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
    sexp(al_sym("portable"), sexp(al_sym("set!"), al_sym("c5"), int64_t{0}))
  ), sexp(
    al_sym("if"),
    sexp(
      al_sym("and"),
      sexp(
        al_sym("or"),
        sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
        sexp(al_sym("=="), al_sym("suite"), int64_t{2})
      ),
      sexp(
        al_sym("and"),
        sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0}),
        sexp(
          al_sym("and"),
          sexp(al_sym("!="), al_sym("c5"), int64_t{0}),
          sexp(al_sym("!="), al_sym("cep"), int64_t{0})
        )
      )
    ),
    sexp(
      al_sym("let"),
      sexp(sexp(al_sym("ectx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{40}))),
      sexp(
        al_sym("$x3"),
        al_sym("ectx"),
        int64_t{0},
        al_sym("hpp"),
        int64_t{8},
        sexp(al_sym("+"), al_sym("sp"), sexp(al_sym("+"), al_sym("pn_off"), int64_t{4})),
        int64_t{16},
        sexp(al_sym("ptr->i64"), al_sym("mask")),
        int64_t{24},
        sexp(al_sym("+"), al_sym("cep"), int64_t{1536}),
        int64_t{32},
        al_sym("cmode")
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
        sexp(al_sym("call"), "rt_aead_aes128_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ectx"))),
        sexp(al_sym("call"), "rt_aead_aes256_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ectx")))
      )
    ),
    sexp(
      al_sym("call-void"),
      "rt_w1d_sslot_quic_hp",
      al_sym("suite"),
      al_sym("fl"),
      al_sym("hpp"),
      al_sym("cep"),
      al_sym("cmode"),
      sexp(al_sym("+"), al_sym("sp"), sexp(al_sym("+"), al_sym("pn_off"), int64_t{4})),
      sexp(al_sym("ptr->i64"), al_sym("mask"))
    )
  ), sexp(
    al_sym("$x8"),
    sexp(
      al_sym("prot_b0"),
      sexp(al_sym("$x5"), al_sym("sptr"), int64_t{0}),
      al_sym("b0_mask"),
      sexp(
        al_sym("-"),
        int64_t{31},
        sexp(al_sym("and"), sexp(al_sym("shr"), al_sym("prot_b0"), int64_t{3}), int64_t{16})
      ),
      al_sym("b0"),
      sexp(
        al_sym("xor"),
        al_sym("prot_b0"),
        sexp(al_sym("and"), sexp(al_sym("$x5"), al_sym("mask"), int64_t{0}), al_sym("b0_mask"))
      ),
      al_sym("pn_len"),
      sexp(al_sym("+"), sexp(al_sym("and"), al_sym("b0"), int64_t{3}), int64_t{1}),
      al_sym("hdr_len"),
      sexp(al_sym("+"), al_sym("pn_off"), al_sym("pn_len")),
      al_sym("pt_len"),
      sexp(al_sym("-"), sexp(al_sym("-"), al_sym("pkt_len"), al_sym("hdr_len")), int64_t{16}),
      al_sym("trunc_pn"),
      int64_t{0}
    ),
    sexp(
      al_sym("if"),
      sexp(
        al_sym("and"),
        sexp(al_sym("!="), al_sym("op"), al_sym("sp")),
        sexp(al_sym(">"), al_sym("pn_off"), int64_t{1})
      ),
      sexp(
        al_sym("memcpy"),
        sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("op"), int64_t{1})),
        sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("sp"), int64_t{1})),
        sexp(al_sym("-"), al_sym("pn_off"), int64_t{1})
      )
    ),
    sexp(al_sym("$x4"), al_sym("optr"), int64_t{0}, al_sym("b0")),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), al_sym("pn_len"), int64_t{4}),
      sexp(
        al_sym("let"),
        sexp(
          sexp(
            al_sym("pnb32"),
            al_sym("i32"),
            sexp(
              al_sym("trunc"),
              al_sym("i32"),
              sexp(
                al_sym("xor"),
                sexp(
                  al_sym("zext"),
                  al_sym("i64"),
                  sexp(
                    al_sym("load"),
                    al_sym("i32"),
                    sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("sp"), al_sym("pn_off"))),
                    int64_t{0}
                  )
                ),
                sexp(
                  al_sym("zext"),
                  al_sym("i64"),
                  sexp(al_sym("load"), al_sym("i32"), al_sym("mask"), int64_t{1})
                )
              )
            )
          )
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("op"), al_sym("pn_off"))),
          int64_t{0},
          al_sym("pnb32")
        ),
        sexp(
          al_sym("set!"),
          al_sym("trunc_pn"),
          sexp(al_sym("zext"), al_sym("i64"), sexp(al_sym("bswap32"), al_sym("pnb32")))
        )
      ),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("j"), int64_t{0}),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("j"), al_sym("pn_len")),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("pnb"),
              sexp(
                al_sym("xor"),
                sexp(
                  al_sym("$x5"),
                  sexp(
                    al_sym("i64->ptr"),
                    sexp(al_sym("+"), al_sym("sp"), sexp(al_sym("+"), al_sym("pn_off"), al_sym("j")))
                  ),
                  int64_t{0}
                ),
                sexp(al_sym("$x5"), al_sym("mask"), sexp(al_sym("+"), int64_t{1}, al_sym("j")))
              )
            ),
            sexp(
              al_sym("set!"),
              al_sym("trunc_pn"),
              sexp(al_sym("or"), sexp(al_sym("shl"), al_sym("trunc_pn"), int64_t{8}), al_sym("pnb"))
            ),
            sexp(
              al_sym("$x4"),
              sexp(
                al_sym("i64->ptr"),
                sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("pn_off"), al_sym("j")))
              ),
              int64_t{0},
              al_sym("pnb")
            )
          ),
          sexp(al_sym("$x23"), al_sym("j"), int64_t{1})
        )
      )
    ),
    sexp(
      al_sym("$x8"),
      sexp(
        al_sym("full_pn"),
        sexp(
          al_sym("call"),
          "rt_w1d_sslot_quic_decode_pn",
          al_sym("largest"),
          al_sym("trunc_pn"),
          al_sym("pn_len")
        ),
        al_sym("ok"),
        int64_t{0},
        al_sym("aead_ran"),
        int64_t{0},
        al_sym("mc"),
        int64_t{0}
      ),
      sexp(
        al_sym("$x11"),
        sexp(
          al_sym("and"),
          sexp(al_sym(">="), al_sym("full_pn"), int64_t{0}),
          sexp(al_sym("<"), al_sym("full_pn"), sexp(al_sym("shl"), int64_t{1}, int64_t{62}))
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("nonce"),
          int64_t{0},
          sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{0})
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("nonce"),
          int64_t{4},
          sexp(
            al_sym("trunc"),
            al_sym("i32"),
            sexp(
              al_sym("xor"),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{4})
              ),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(
                  al_sym("bswap32"),
                  sexp(
                    al_sym("trunc"),
                    al_sym("i32"),
                    sexp(al_sym("shr"), al_sym("full_pn"), int64_t{32})
                  )
                )
              )
            )
          )
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("nonce"),
          int64_t{8},
          sexp(
            al_sym("trunc"),
            al_sym("i32"),
            sexp(
              al_sym("xor"),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{8})
              ),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("bswap32"), sexp(al_sym("trunc"), al_sym("i32"), al_sym("full_pn")))
              )
            )
          )
        ),
        sexp(
          al_sym("if"),
          sexp(
            al_sym("and"),
            sexp(
              al_sym("or"),
              sexp(al_sym("=="), al_sym("suite"), int64_t{1}),
              sexp(al_sym("=="), al_sym("suite"), int64_t{2})
            ),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0})
          ),
          sexp(
            al_sym("let"),
            sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{112}))),
            sexp(
              al_sym("$x3"),
              al_sym("ctx"),
              int64_t{0},
              al_sym("kp"),
              int64_t{8},
              sexp(al_sym("ptr->i64"), al_sym("nonce")),
              int64_t{16},
              al_sym("op"),
              int64_t{24},
              al_sym("hdr_len"),
              int64_t{32},
              sexp(al_sym("+"), al_sym("sp"), al_sym("hdr_len")),
              int64_t{40},
              al_sym("pt_len"),
              int64_t{48},
              sexp(al_sym("+"), al_sym("op"), al_sym("hdr_len")),
              int64_t{56},
              sexp(al_sym("+"), al_sym("sp"), sexp(al_sym("+"), al_sym("hdr_len"), al_sym("pt_len"))),
              int64_t{64},
              int64_t{1},
              int64_t{72},
              al_sym("fl"),
              int64_t{80},
              int64_t{12},
              int64_t{88},
              al_sym("cep"),
              int64_t{96},
              al_sym("cmode"),
              int64_t{104},
              int64_t{0}
            ),
            sexp(
              al_sym("set!"),
              al_sym("ok"),
              sexp(
                al_sym("call"),
                "rt_w1d_aes_gcm_hw_cached",
                al_sym("ctx"),
                al_sym("suite"),
                al_sym("cmode"),
                al_sym("pt_len")
              )
            )
          ),
          sexp(
            al_sym("set!"),
            al_sym("ok"),
            sexp(
              al_sym("call"),
              "rt_w1d_sslot_quic_aead",
              al_sym("suite"),
              al_sym("fl"),
              al_sym("kp"),
              al_sym("cep"),
              al_sym("cmode"),
              sexp(al_sym("ptr->i64"), al_sym("nonce")),
              al_sym("op"),
              al_sym("hdr_len"),
              sexp(al_sym("+"), al_sym("sp"), al_sym("hdr_len")),
              al_sym("pt_len"),
              sexp(al_sym("+"), al_sym("op"), al_sym("hdr_len")),
              sexp(al_sym("+"), al_sym("sp"), sexp(al_sym("+"), al_sym("hdr_len"), al_sym("pt_len"))),
              int64_t{1}
            )
          )
        ),
        sexp(al_sym("set!"), al_sym("aead_ran"), int64_t{1})
      ),
      sexp(
        al_sym("impl"),
        sexp(al_sym("wasm32"), sexp(al_sym("progn"))),
        sexp(
          al_sym("portable"),
          sexp(
            al_sym("set!"),
            al_sym("mc"),
            sexp(al_sym("$x6"), sexp(al_sym("sym-addr"), "rt_multicore_active"), int64_t{0})
          )
        )
      ),
      sexp(
        al_sym("if"),
        sexp(
          al_sym("and"),
          sexp(al_sym("!="), al_sym("cep"), int64_t{0}),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), al_sym("cmode"), int64_t{2}),
            sexp(al_sym("!="), al_sym("mc"), int64_t{0})
          )
        ),
        sexp(
          al_sym("if"),
          sexp(
            al_sym("and"),
            sexp(al_sym("=="), al_sym("cmode"), int64_t{1}),
            sexp(al_sym("=="), al_sym("aead_ran"), int64_t{0})
          ),
          sexp(al_sym("call-void"), "rt_w1d_sslot_gcm_abort", al_sym("cep")),
          sexp(al_sym("call-void"), "rt_w1d_sslot_gcm_release", al_sym("cep"), al_sym("cmode"))
        )
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("basep"), sexp(al_sym("ptr->i64"), al_sym("rawbuf"))),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rawbuf"), int64_t{96})
      ),
      sexp(al_sym("store-rel"), al_sym("i64"), al_sym("nonce"), int64_t{0}, int64_t{0}),
      sexp(al_sym("store-rel"), al_sym("i64"), al_sym("nonce"), int64_t{8}, int64_t{0}),
      sexp(al_sym("store-rel"), al_sym("i64"), al_sym("mask"), int64_t{0}, int64_t{0}),
      sexp(al_sym("store-rel"), al_sym("i64"), al_sym("mask"), int64_t{8}, int64_t{0}),
      sexp(
        al_sym("$x11"),
        sexp(al_sym("=="), al_sym("ok"), int64_t{1}),
        sexp(
          al_sym("store"),
          al_sym("i64"),
          sexp(
            al_sym("i64->ptr"),
            sexp(al_sym("+"), al_sym("op"), sexp(al_sym("-"), al_sym("pkt_len"), int64_t{16}))
          ),
          int64_t{0},
          al_sym("full_pn")
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          sexp(
            al_sym("i64->ptr"),
            sexp(al_sym("+"), al_sym("op"), sexp(al_sym("-"), al_sym("pkt_len"), int64_t{8}))
          ),
          int64_t{0},
          sexp(al_sym("trunc"), al_sym("i32"), al_sym("hdr_len"))
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          sexp(
            al_sym("i64->ptr"),
            sexp(al_sym("+"), al_sym("op"), sexp(al_sym("-"), al_sym("pkt_len"), int64_t{4}))
          ),
          int64_t{0},
          sexp(al_sym("trunc"), al_sym("i32"), al_sym("pt_len"))
        ),
        sexp(al_sym("ret"), int64_t{1})
      ),
      sexp(al_sym("call-void"), "rt_w1d_sslot_zero_bytes", al_sym("optr"), al_sym("pkt_len")),
      sexp(al_sym("ret"), int64_t{0})
    )
  )))));
}

/// Zero-allocation QUIC v1 packet open builtin entrypoints (`secret-slot-quic-1rtt-open-into`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_quic_open_into() {
  return sexp(sexp(al_sym("routine"), "rt_w1d_sslot_quic_open_into", sexp(
    sexp(al_sym("affine"), al_sym("i64")),
    sexp(al_sym("dst"), al_sym("val")),
    sexp(al_sym("suitev"), al_sym("val")),
    sexp(al_sym("hv"), al_sym("val")),
    sexp(al_sym("largestv"), al_sym("val")),
    sexp(al_sym("pnoffv"), al_sym("val")),
    sexp(al_sym("pkt"), al_sym("val")),
    sexp(al_sym("pktlenv"), al_sym("val"))
  ), al_sym("->"), sexp(al_sym("val")), sexp(
    al_sym("$x9"),
    sexp(
      al_sym("dw"),
      sexp(al_sym("val->i64"), al_sym("dst")),
      al_sym("sw"),
      sexp(al_sym("val->i64"), al_sym("pkt")),
      al_sym("ws"),
      sexp(al_sym("val->i64"), al_sym("suitev")),
      al_sym("wh"),
      sexp(al_sym("val->i64"), al_sym("hv")),
      al_sym("wo"),
      sexp(al_sym("val->i64"), al_sym("pnoffv")),
      al_sym("wl"),
      sexp(al_sym("val->i64"), al_sym("pktlenv"))
    ),
    sexp(
      al_sym("$x16"),
      sexp(al_sym("!="), sexp(al_sym("and"), al_sym("dw"), int64_t{7}), int64_t{5}),
      "rt_w1d_err_not_u8v_val",
      al_sym("dw")
    ),
    sexp(
      al_sym("$x16"),
      sexp(
        al_sym("!="),
        sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("dw"), int64_t{-5}), int64_t{248}),
        int64_t{248}
      ),
      "rt_w1d_err_not_u8v_val",
      al_sym("dw")
    ),
    sexp(
      al_sym("$x16"),
      sexp(al_sym("!="), sexp(al_sym("and"), al_sym("sw"), int64_t{7}), int64_t{5}),
      "rt_w1d_err_not_u8v_val",
      al_sym("sw")
    ),
    sexp(
      al_sym("$x16"),
      sexp(
        al_sym("!="),
        sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("sw"), int64_t{-5}), int64_t{248}),
        int64_t{248}
      ),
      "rt_w1d_err_not_u8v_val",
      al_sym("sw")
    ),
    sexp(
      al_sym("$x11"),
      sexp(
        al_sym("!="),
        sexp(
          al_sym("and"),
          sexp(
            al_sym("or"),
            sexp(al_sym("or"), al_sym("ws"), al_sym("wh")),
            sexp(al_sym("or"), al_sym("wo"), al_sym("wl"))
          ),
          int64_t{7}
        ),
        int64_t{0}
      ),
      sexp(al_sym("call-void"), "rt_err_not_num"),
      sexp(al_sym("ret"), sexp(nullptr))
    ),
    sexp(
      al_sym("$x8"),
      sexp(
        al_sym("largest"),
        sexp(al_sym("call"), "rt_w1d_val_to_i64", al_sym("largestv")),
        al_sym("suite"),
        sexp(al_sym("sar"), al_sym("ws"), int64_t{3}),
        al_sym("h"),
        sexp(al_sym("sar"), al_sym("wh"), int64_t{3}),
        al_sym("pn_off"),
        sexp(al_sym("sar"), al_sym("wo"), int64_t{3}),
        al_sym("pkt_len"),
        sexp(al_sym("sar"), al_sym("wl"), int64_t{3}),
        al_sym("dlen"),
        sexp(al_sym("$x6"), al_sym("dw"), int64_t{3}),
        al_sym("srclen"),
        sexp(al_sym("$x6"), al_sym("sw"), int64_t{3}),
        al_sym("u32lim"),
        sexp(al_sym("shl"), int64_t{1}, int64_t{32})
      ),
      sexp(
        al_sym("$x11"),
        sexp(
          al_sym("or"),
          sexp(al_sym("<"), al_sym("suite"), int64_t{1}),
          sexp(al_sym(">"), al_sym("suite"), int64_t{3}),
          sexp(al_sym("<"), al_sym("largest"), int64_t{-1}),
          sexp(al_sym(">="), al_sym("largest"), sexp(al_sym("shl"), int64_t{1}, int64_t{62}))
        ),
        sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(
        al_sym("$x16"),
        sexp(
          al_sym("or"),
          sexp(al_sym("<"), al_sym("pn_off"), int64_t{1}),
          sexp(al_sym("<"), al_sym("pkt_len"), int64_t{0}),
          sexp(al_sym(">"), al_sym("pkt_len"), al_sym("srclen")),
          sexp(al_sym(">"), al_sym("pkt_len"), al_sym("dlen"))
        ),
        "rt_prim_oob_val"
      ),
      sexp(
        al_sym("$x11"),
        sexp(
          al_sym("or"),
          sexp(al_sym(">="), al_sym("pn_off"), sexp(al_sym("-"), al_sym("u32lim"), int64_t{4})),
          sexp(al_sym(">="), al_sym("pkt_len"), al_sym("u32lim"))
        ),
        sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_aead_too_long")),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("sb"),
          sexp(al_sym("tc-load"), al_sym("sandbox")),
          al_sym("reuse"),
          int64_t{0},
          al_sym("obj"),
          int64_t{0},
          al_sym("dobj"),
          sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("dst")), int64_t{5})
        ),
        sexp(
          al_sym("$x15"),
          sexp(
            al_sym("and"),
            sexp(al_sym("!="), al_sym("affine"), int64_t{0}),
            sexp(al_sym("!="), al_sym("sb"), int64_t{2}),
            sexp(
              al_sym("or"),
              sexp(
                al_sym("and"),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("arena-base")), int64_t{0}),
                sexp(
                  al_sym("and"),
                  sexp(al_sym("u>="), al_sym("dobj"), sexp(al_sym("tc-load"), al_sym("nursery-start"))),
                  sexp(al_sym("u<"), al_sym("dobj"), sexp(al_sym("tc-load"), al_sym("nursery-end")))
                )
              ),
              sexp(
                al_sym("=="),
                sexp(al_sym("call"), "rt_w1d_vec_writable", al_sym("dobj")),
                int64_t{1}
              )
            )
          ),
          al_sym("reuse"),
          int64_t{1}
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("or"),
            sexp(al_sym("<"), al_sym("pkt_len"), int64_t{21}),
            sexp(al_sym(">"), al_sym("pn_off"), sexp(al_sym("-"), al_sym("pkt_len"), int64_t{20}))
          ),
          sexp(
            al_sym("if"),
            sexp(
              al_sym("and"),
              sexp(al_sym("=="), al_sym("reuse"), int64_t{1}),
              sexp(al_sym(">"), al_sym("pkt_len"), int64_t{0})
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sslot_zero_bytes",
              sexp(
                al_sym("i64->ptr"),
                sexp(al_sym("+"), sexp(al_sym("val->i64"), al_sym("dst")), int64_t{11})
              ),
              al_sym("pkt_len")
            )
          ),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("sb"), int64_t{2}),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sb_charge",
            sexp(
              al_sym("+"),
              sexp(al_sym("+"), int64_t{2}, sexp(al_sym("shr"), al_sym("pkt_len"), int64_t{4})),
              sexp(
                al_sym("$x13"),
                al_sym("reuse"),
                sexp(
                  al_sym("shr"),
                  sexp(al_sym("and"), sexp(al_sym("+"), al_sym("dlen"), int64_t{23}), int64_t{-8}),
                  int64_t{6}
                ),
                int64_t{0}
              )
            )
          )
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("reuse"), int64_t{1}),
          sexp(
            al_sym("set!"),
            al_sym("obj"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("dst")), int64_t{5})
          ),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("total"),
              sexp(al_sym("and"), sexp(al_sym("+"), al_sym("dlen"), int64_t{23}), int64_t{-8})
            ),
            sexp(al_sym("set!"), al_sym("obj"), sexp(al_sym("call"), "rt_alloc", al_sym("total"))),
            sexp(
              al_sym("$x9"),
              sexp(
                al_sym("dsrc"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("dst")), int64_t{5})
              ),
              sexp(
                al_sym("memcpy"),
                sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("obj"), int64_t{8})),
                sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("dsrc"), int64_t{8})),
                sexp(al_sym("-"), al_sym("total"), int64_t{8})
              ),
              sexp(
                al_sym("store"),
                al_sym("i64"),
                sexp(al_sym("i64->ptr"), al_sym("obj")),
                int64_t{0},
                sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("dsrc"), int64_t{0}), int64_t{-5})
              )
            )
          )
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(
              al_sym("res"),
              al_sym("val"),
              sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("obj"), int64_t{5}))
            ),
            sexp(
              al_sym("$x2"),
              al_sym("sp"),
              sexp(al_sym("+"), sexp(al_sym("val->i64"), al_sym("pkt")), int64_t{11}),
              al_sym("op"),
              sexp(al_sym("+"), sexp(al_sym("val->i64"), al_sym("res")), int64_t{11}),
              al_sym("rc"),
              sexp(
                al_sym("call"),
                "rt_w1d_sslot_quic_open_exec",
                al_sym("suite"),
                al_sym("h"),
                al_sym("largest"),
                al_sym("pn_off"),
                al_sym("sp"),
                al_sym("op"),
                al_sym("pkt_len")
              )
            )
          ),
          sexp(
            al_sym("$x11"),
            sexp(al_sym("<"), al_sym("rc"), int64_t{0}),
            sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(al_sym("$x14"), sexp(al_sym("=="), al_sym("rc"), int64_t{1}), al_sym("res")),
          sexp(al_sym("ret"), sexp(nullptr))
        )
      )
    )
  )), sexp(
    al_sym("routine"),
    "rt_b_secret_slot_quic_1rtt_open_into",
    sexp(
      sexp(al_sym("dst"), al_sym("val")),
      sexp(al_sym("suite"), al_sym("val")),
      sexp(al_sym("h"), al_sym("val")),
      sexp(al_sym("largest"), al_sym("val")),
      sexp(al_sym("pnoff"), al_sym("val")),
      sexp(al_sym("pkt"), al_sym("val")),
      sexp(al_sym("pktlen"), al_sym("val"))
    ),
    al_sym("val"),
    sexp(
      al_sym("tailcall"),
      "rt_w1d_sslot_quic_open_into",
      int64_t{0},
      al_sym("dst"),
      al_sym("suite"),
      al_sym("h"),
      al_sym("largest"),
      al_sym("pnoff"),
      al_sym("pkt"),
      al_sym("pktlen")
    )
  ), sexp(
    al_sym("routine"),
    "rt_fbip_secret_slot_quic_1rtt_open_into",
    sexp(
      sexp(al_sym("dst"), al_sym("val")),
      sexp(al_sym("suite"), al_sym("val")),
      sexp(al_sym("h"), al_sym("val")),
      sexp(al_sym("largest"), al_sym("val")),
      sexp(al_sym("pnoff"), al_sym("val")),
      sexp(al_sym("pkt"), al_sym("val")),
      sexp(al_sym("pktlen"), al_sym("val"))
    ),
    al_sym("val"),
    sexp(
      al_sym("tailcall"),
      "rt_w1d_sslot_quic_open_into",
      int64_t{1},
      al_sym("dst"),
      al_sym("suite"),
      al_sym("h"),
      al_sym("largest"),
      al_sym("pnoff"),
      al_sym("pkt"),
      al_sym("pktlen")
    )
  ));
}

/// Pre-expanded HW AES-GCM cache-HIT dispatcher + fast SecretSlot AES-128/256-ECB raw and string builtins.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_ecb_routines() {
  return sexp(sexp(
    al_sym("routine"),
    "rt_w1d_aes_gcm_hw_cached",
    sexp(
      sexp(al_sym("ctx"), al_sym("ptr")),
      sexp(al_sym("$x7"), al_sym("alg"), al_sym("cmode"), al_sym("plen"))
    ),
    al_sym("->"),
    sexp(al_sym("i64")),
    sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
    sexp(
      al_sym("impl"),
      sexp(
        al_sym("x86-64"),
        sexp(
          al_sym("if"),
          sexp(
            al_sym("and"),
            sexp(al_sym("=="), al_sym("cmode"), int64_t{2}),
            sexp(al_sym("<"), al_sym("plen"), int64_t{256})
          ),
          sexp(
            al_sym("if"),
            sexp(al_sym("=="), al_sym("alg"), int64_t{1}),
            sexp(
              al_sym("ret"),
              sexp(
                al_sym("call"),
                "rt_aead_aes128_gcm_fast_hw",
                sexp(al_sym("ptr->i64"), al_sym("ctx"))
              )
            ),
            sexp(
              al_sym("ret"),
              sexp(
                al_sym("call"),
                "rt_aead_aes256_gcm_fast_hw",
                sexp(al_sym("ptr->i64"), al_sym("ctx"))
              )
            )
          )
        )
      ),
      sexp(al_sym("portable"), sexp(al_sym("progn")))
    ),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), al_sym("alg"), int64_t{1}),
      sexp(
        al_sym("ret"),
        sexp(al_sym("call"), "rt_aead_aes128_gcm_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
      ),
      sexp(
        al_sym("ret"),
        sexp(al_sym("call"), "rt_aead_aes256_gcm_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
      )
    )
  ), sexp(
    al_sym("routine"),
    "rt_w1d_sslot_ecb_exec_slow",
    sexp(
      sexp(
        al_sym("$x7"),
        al_sym("alg"),
        al_sym("h"),
        al_sym("fl"),
        al_sym("bp"),
        al_sym("op")
      )
    ),
    al_sym("->"),
    sexp(al_sym("i64")),
    sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")),
    sexp(
      al_sym("let"),
      sexp(
        sexp(
          al_sym("$x2"),
          al_sym("wantk"),
          sexp(
            al_sym("if"),
            sexp(al_sym("=="), al_sym("alg"), int64_t{5}),
            int64_t{16},
            int64_t{32}
          ),
          al_sym("nr"),
          sexp(
            al_sym("if"),
            sexp(al_sym("=="), al_sym("alg"), int64_t{5}),
            int64_t{10},
            int64_t{14}
          )
        ),
        sexp(al_sym("kbuf"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{96})),
        sexp(al_sym("info"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
        sexp(al_sym("c5"), al_sym("i64"), int64_t{0})
      ),
      sexp(
        al_sym("impl"),
        sexp(al_sym("x86-64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
        sexp(al_sym("aarch64"), sexp(al_sym("set!"), al_sym("c5"), int64_t{1})),
        sexp(al_sym("portable"), sexp(al_sym("set!"), al_sym("c5"), int64_t{0}))
      ),
      sexp(
        al_sym("if"),
        sexp(
          al_sym("and"),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0}),
          sexp(al_sym("!="), al_sym("c5"), int64_t{0})
        ),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("klen"),
            sexp(
              al_sym("call"),
              "rt_w1d_sslot_gcm_acquire",
              al_sym("h"),
              al_sym("alg"),
              al_sym("fl"),
              al_sym("kbuf"),
              al_sym("info")
            )
          ),
          sexp(
            al_sym("$x11"),
            sexp(al_sym("!="), al_sym("klen"), al_sym("wantk")),
            sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("kbuf"), int64_t{96}),
            sexp(al_sym("ret"), int64_t{-1})
          ),
          sexp(
            al_sym("let"),
            sexp(
              sexp(
                al_sym("$x2"),
                al_sym("cep"),
                sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{0}),
                al_sym("cmode"),
                sexp(al_sym("load"), al_sym("i64"), al_sym("info"), int64_t{8})
              ),
              sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{40})),
              sexp(al_sym("mc"), al_sym("i64"), int64_t{0})
            ),
            sexp(
              al_sym("$x3"),
              al_sym("ctx"),
              int64_t{0},
              sexp(al_sym("ptr->i64"), al_sym("kbuf")),
              int64_t{8},
              al_sym("bp"),
              int64_t{16},
              al_sym("op"),
              int64_t{24},
              al_sym("cep"),
              int64_t{32},
              al_sym("cmode")
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("alg"), int64_t{5}),
              sexp(al_sym("call"), "rt_aead_aes128_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx"))),
              sexp(al_sym("call"), "rt_aead_aes256_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
            ),
            sexp(
              al_sym("impl"),
              sexp(al_sym("wasm32"), sexp(al_sym("progn"))),
              sexp(
                al_sym("portable"),
                sexp(
                  al_sym("set!"),
                  al_sym("mc"),
                  sexp(al_sym("$x6"), sexp(al_sym("sym-addr"), "rt_multicore_active"), int64_t{0})
                )
              )
            ),
            sexp(
              al_sym("if"),
              sexp(
                al_sym("and"),
                sexp(al_sym("!="), al_sym("cep"), int64_t{0}),
                sexp(
                  al_sym("or"),
                  sexp(al_sym("!="), al_sym("cmode"), int64_t{2}),
                  sexp(al_sym("!="), al_sym("mc"), int64_t{0})
                )
              ),
              sexp(al_sym("call-void"), "rt_w1d_sslot_gcm_release", al_sym("cep"), al_sym("cmode"))
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("!="), al_sym("cmode"), int64_t{2}),
              sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("kbuf"), int64_t{32})
            ),
            sexp(al_sym("ret"), int64_t{1})
          )
        )
      ),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("kp"),
          sexp(
            al_sym("call"),
            "rt_w1d_sslot_borrow",
            al_sym("h"),
            al_sym("wantk"),
            al_sym("kbuf")
          )
        ),
        sexp(al_sym("$x14"), sexp(al_sym("=="), al_sym("kp"), int64_t{0}), int64_t{-1}),
        sexp(
          al_sym("$x12"),
          sexp(al_sym("and"), al_sym("fl"), int64_t{2}),
          sexp(
            al_sym("let"),
            sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{40}))),
            sexp(
              al_sym("$x3"),
              al_sym("ctx"),
              int64_t{0},
              al_sym("kp"),
              int64_t{8},
              al_sym("bp"),
              int64_t{16},
              al_sym("op"),
              int64_t{24},
              int64_t{0},
              int64_t{32},
              int64_t{0}
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("alg"), int64_t{5}),
              sexp(al_sym("call"), "rt_aead_aes128_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx"))),
              sexp(al_sym("call"), "rt_aead_aes256_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
            )
          ),
          sexp(
            al_sym("progn"),
            sexp(
              al_sym("call-void"),
              "rt_w1d_aes_ecb_enc_sw_run",
              al_sym("kp"),
              al_sym("nr"),
              al_sym("bp"),
              al_sym("op")
            ),
            sexp(al_sym("call-void"), "rt_w1d_aes_scrub_stack")
          )
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("kp"), sexp(al_sym("ptr->i64"), al_sym("kbuf"))),
          sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("kbuf"), int64_t{32})
        ),
        sexp(al_sym("ret"), int64_t{1})
      )
    )
  ), sexp(
    al_sym("routine"),
    "rt_w1d_sslot_ecb_exec",
    sexp(
      sexp(
        al_sym("$x7"),
        al_sym("alg"),
        al_sym("h"),
        al_sym("bp"),
        al_sym("op"),
        al_sym("olen")
      )
    ),
    al_sym("i64"),
    sexp(al_sym("$x14"), sexp(al_sym("<="), al_sym("h"), int64_t{0}), int64_t{-1}),
    sexp(
      al_sym("$x8"),
      sexp(
        al_sym("f0"),
        sexp(
          al_sym("load-acq"),
          al_sym("i64"),
          sexp(
            al_sym("i64->ptr"),
            sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_aead_hw_flags"))
          ),
          int64_t{0}
        ),
        al_sym("fl"),
        sexp(
          al_sym("$x12"),
          al_sym("f0"),
          al_sym("f0"),
          sexp(al_sym("call"), "rt_w1d_aead_hw_flags")
        ),
        al_sym("fast_arch"),
        int64_t{0},
        al_sym("mc"),
        int64_t{1}
      ),
      sexp(
        al_sym("impl"),
        sexp(al_sym("x86-64"), sexp(al_sym("set!"), al_sym("fast_arch"), int64_t{1})),
        sexp(al_sym("aarch64"), sexp(al_sym("set!"), al_sym("fast_arch"), int64_t{1})),
        sexp(al_sym("portable"), sexp(al_sym("set!"), al_sym("fast_arch"), int64_t{0}))
      ),
      sexp(
        al_sym("impl"),
        sexp(al_sym("wasm32"), sexp(al_sym("progn"))),
        sexp(
          al_sym("portable"),
          sexp(
            al_sym("set!"),
            al_sym("mc"),
            sexp(al_sym("$x6"), sexp(al_sym("sym-addr"), "rt_multicore_active"), int64_t{0})
          )
        )
      ),
      sexp(
        al_sym("if"),
        sexp(
          al_sym("and"),
          sexp(al_sym("!="), al_sym("fast_arch"), int64_t{0}),
          sexp(al_sym("=="), al_sym("mc"), int64_t{0}),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("fl"), int64_t{2}), int64_t{0})
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(
              al_sym("hdr"),
              al_sym("ptr"),
              sexp(al_sym("i64->ptr"), sexp(al_sym("call"), "rt_w1d_sslot_hdr"))
            ),
            sexp(
              al_sym("$x2"),
              al_sym("ctbl"),
              sexp(al_sym("load-acq"), al_sym("i64"), al_sym("hdr"), int64_t{32}),
              al_sym("tbl"),
              sexp(al_sym("load-acq"), al_sym("i64"), al_sym("hdr"), int64_t{8})
            )
          ),
          sexp(
            al_sym("if"),
            sexp(
              al_sym("and"),
              sexp(al_sym("!="), al_sym("ctbl"), int64_t{0}),
              sexp(al_sym("!="), al_sym("tbl"), int64_t{0})
            ),
            sexp(
              al_sym("$x9"),
              sexp(al_sym("sh"), int64_t{0}),
              sexp(
                al_sym("impl"),
                sexp(al_sym("wasm32"), sexp(al_sym("progn"))),
                sexp(
                  al_sym("portable"),
                  sexp(
                    al_sym("$x9"),
                    sexp(al_sym("b"), sexp(al_sym("tc-load"), al_sym("base"))),
                    sexp(
                      al_sym("set!"),
                      al_sym("sh"),
                      sexp(
                        al_sym("and"),
                        sexp(
                          al_sym("+"),
                          sexp(al_sym("shr"), al_sym("b"), int64_t{14}),
                          sexp(al_sym("shr"), al_sym("b"), int64_t{18})
                        ),
                        int64_t{15}
                      )
                    )
                  )
                )
              ),
              sexp(
                al_sym("let*"),
                sexp(
                  sexp(
                    al_sym("ep"),
                    al_sym("i64"),
                    sexp(
                      al_sym("+"),
                      sexp(al_sym("+"), al_sym("ctbl"), sexp(al_sym("shl"), al_sym("sh"), int64_t{15})),
                      sexp(
                        al_sym("shl"),
                        sexp(al_sym("and"), sexp(al_sym("+"), al_sym("h"), al_sym("alg")), int64_t{15}),
                        int64_t{11}
                      )
                    )
                  ),
                  sexp(al_sym("e"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("ep")))
                ),
                sexp(
                  al_sym("if"),
                  sexp(
                    al_sym("and"),
                    sexp(
                      al_sym("=="),
                      sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{0}),
                      al_sym("h")
                    ),
                    sexp(
                      al_sym("=="),
                      sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{8}),
                      al_sym("alg")
                    ),
                    sexp(
                      al_sym("=="),
                      sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{24}),
                      al_sym("fl")
                    ),
                    sexp(
                      al_sym("=="),
                      sexp(al_sym("load"), al_sym("i64"), al_sym("e"), int64_t{16}),
                      int64_t{2}
                    )
                  ),
                  sexp(
                    al_sym("let"),
                    sexp(
                      sexp(
                        al_sym("sp"),
                        al_sym("ptr"),
                        sexp(
                          al_sym("i64->ptr"),
                          sexp(
                            al_sym("+"),
                            al_sym("tbl"),
                            sexp(al_sym("shl"), sexp(al_sym("and"), al_sym("h"), int64_t{4095}), int64_t{7})
                          )
                        )
                      )
                    ),
                    sexp(
                      al_sym("if"),
                      sexp(
                        al_sym("=="),
                        sexp(al_sym("load"), al_sym("i64"), al_sym("sp"), int64_t{0}),
                        sexp(al_sym("shr"), al_sym("h"), int64_t{12})
                      ),
                      sexp(
                        al_sym("let"),
                        sexp(sexp(al_sym("ctx"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{40}))),
                        sexp(
                          al_sym("$x3"),
                          al_sym("ctx"),
                          int64_t{0},
                          int64_t{0},
                          int64_t{8},
                          al_sym("bp"),
                          int64_t{16},
                          al_sym("op"),
                          int64_t{24},
                          al_sym("ep"),
                          int64_t{32},
                          sexp(
                            al_sym("if"),
                            sexp(al_sym("=="), al_sym("olen"), int64_t{5}),
                            int64_t{6},
                            int64_t{2}
                          )
                        ),
                        sexp(
                          al_sym("if"),
                          sexp(al_sym("=="), al_sym("alg"), int64_t{5}),
                          sexp(al_sym("call"), "rt_aead_aes128_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx"))),
                          sexp(al_sym("call"), "rt_aead_aes256_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
                        ),
                        sexp(al_sym("ret"), int64_t{1})
                      ),
                      sexp(al_sym("ret"), int64_t{-1})
                    )
                  )
                )
              )
            )
          )
        )
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("olen"), int64_t{16}),
        sexp(
          al_sym("tailcall"),
          "rt_w1d_sslot_ecb_exec_slow",
          al_sym("alg"),
          al_sym("h"),
          al_sym("fl"),
          al_sym("bp"),
          al_sym("op")
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(al_sym("tmp"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
            sexp(
              al_sym("rc"),
              al_sym("i64"),
              sexp(
                al_sym("call"),
                "rt_w1d_sslot_ecb_exec_slow",
                al_sym("alg"),
                al_sym("h"),
                al_sym("fl"),
                al_sym("bp"),
                sexp(al_sym("ptr->i64"), al_sym("tmp"))
              )
            )
          ),
          sexp(
            al_sym("$x11"),
            sexp(al_sym("<"), al_sym("rc"), int64_t{0}),
            sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("tmp"), int64_t{16}),
            sexp(al_sym("ret"), int64_t{-1})
          ),
          sexp(
            al_sym("store"),
            al_sym("i32"),
            sexp(al_sym("i64->ptr"), al_sym("op")),
            int64_t{0},
            sexp(al_sym("load"), al_sym("i32"), al_sym("tmp"), int64_t{0})
          ),
          sexp(
            al_sym("store"),
            al_sym("i8"),
            sexp(al_sym("i64->ptr"), al_sym("op")),
            int64_t{4},
            sexp(al_sym("load"), al_sym("i8"), al_sym("tmp"), int64_t{4})
          ),
          sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("tmp"), int64_t{16}),
          sexp(al_sym("ret"), int64_t{1})
        )
      )
    )
  ), sexp(
    al_sym("routine"),
    "rt_w1d_sslot_ecb_str_slow",
    sexp(
      sexp(al_sym("$x7"), al_sym("alg"), al_sym("h")),
      sexp(al_sym("blk"), al_sym("val"))
    ),
    al_sym("->"),
    sexp(al_sym("val")),
    sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
      sexp(al_sym("call-void"), "rt_w1d_sb_charge", int64_t{4})
    ),
    sexp(
      al_sym("let*"),
      sexp(
        sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{16})),
        sexp(
          al_sym("rc"),
          al_sym("i64"),
          sexp(
            al_sym("call"),
            "rt_w1d_sslot_ecb_exec",
            al_sym("alg"),
            al_sym("h"),
            sexp(
              al_sym("+"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("blk")), int64_t{2}),
              int64_t{16}
            ),
            sexp(
              al_sym("+"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2}),
              int64_t{16}
            ),
            int64_t{16}
          )
        )
      ),
      sexp(
        al_sym("$x11"),
        sexp(al_sym("<"), al_sym("rc"), int64_t{0}),
        sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(al_sym("ret"), al_sym("out"))
    )
  ), sexp(
    al_sym("routine"),
    "rt_w1d_sslot_ecb_str",
    sexp(
      sexp(al_sym("alg"), al_sym("i64")),
      sexp(al_sym("hv"), al_sym("val")),
      sexp(al_sym("blk"), al_sym("val"))
    ),
    al_sym("val"),
    sexp(
      al_sym("$x9"),
      sexp(
        al_sym("wh"),
        sexp(al_sym("val->i64"), al_sym("hv")),
        al_sym("wb"),
        sexp(al_sym("val->i64"), al_sym("blk"))
      ),
      sexp(
        al_sym("$x11"),
        sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wh"), int64_t{7}), int64_t{0}),
        sexp(al_sym("call-void"), "rt_err_not_num"),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(
        al_sym("$x11"),
        sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wb"), int64_t{7}), int64_t{2}),
        sexp(al_sym("call-void"), "rt_err_not_str"),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(
        al_sym("$x11"),
        sexp(
          al_sym("!="),
          sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wb"), int64_t{2}), int64_t{8}),
          int64_t{16}
        ),
        sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(
        al_sym("$x8"),
        sexp(
          al_sym("h"),
          sexp(al_sym("sar"), al_sym("wh"), int64_t{3}),
          al_sym("hp0"),
          sexp(al_sym("hp-get")),
          al_sym("lim"),
          sexp(al_sym("hl-get")),
          al_sym("nxt"),
          sexp(al_sym("+"), al_sym("hp0"), int64_t{40})
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
            sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
            sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
            sexp(al_sym("u>"), al_sym("nxt"), al_sym("lim"))
          ),
          "rt_w1d_sslot_ecb_str_slow",
          al_sym("alg"),
          al_sym("h"),
          al_sym("blk")
        ),
        sexp(al_sym("hp-set"), al_sym("nxt")),
        sexp(
          al_sym("let"),
          sexp(sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0")))),
          sexp(
            al_sym("$x3"),
            al_sym("op"),
            int64_t{0},
            int64_t{10256},
            int64_t{8},
            int64_t{16},
            int64_t{32},
            int64_t{0}
          ),
          sexp(
            al_sym("$x11"),
            sexp(
              al_sym("<"),
              sexp(
                al_sym("call"),
                "rt_w1d_sslot_ecb_exec",
                al_sym("alg"),
                al_sym("h"),
                sexp(al_sym("+"), sexp(al_sym("-"), al_sym("wb"), int64_t{2}), int64_t{16}),
                sexp(al_sym("+"), al_sym("hp0"), int64_t{16}),
                int64_t{16}
              ),
              int64_t{0}
            ),
            sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(
            al_sym("ret"),
            sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("hp0"), int64_t{2}))
          )
        )
      )
    )
  ), sexp(
    al_sym("routine"),
    "rt_b_secret_slot_aes256_ecb",
    sexp(sexp(al_sym("hv"), al_sym("val")), sexp(al_sym("blk"), al_sym("val"))),
    al_sym("val"),
    sexp(
      al_sym("tailcall"),
      "rt_w1d_sslot_ecb_str",
      int64_t{6},
      al_sym("hv"),
      al_sym("blk")
    )
  ));
}

/// Zero-allocation FBIP `!u8-vec` SecretSlot ECB/HP & word builtins (`secret-slot-aes{128,256}-ecb-into`, `-ecb-u64`, `-hp-mask5`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sslot_ecb_into_routines() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_sslot_ecb_into",
      sexp(
        sexp(al_sym("$x7"), al_sym("affine"), al_sym("alg")),
        sexp(al_sym("dst"), al_sym("val")),
        sexp(al_sym("hv"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("olenv"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("dw"),
          sexp(al_sym("val->i64"), al_sym("dst")),
          al_sym("sw"),
          sexp(al_sym("val->i64"), al_sym("src")),
          al_sym("wh"),
          sexp(al_sym("val->i64"), al_sym("hv")),
          al_sym("wo"),
          sexp(al_sym("val->i64"), al_sym("olenv"))
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("dw"), int64_t{7}), int64_t{5}),
            sexp(
              al_sym("!="),
              sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("dw"), int64_t{-5}), int64_t{248}),
              int64_t{248}
            )
          ),
          "rt_w1d_err_not_u8v_val",
          al_sym("dw")
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("sw"), int64_t{7}), int64_t{5}),
            sexp(
              al_sym("!="),
              sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("sw"), int64_t{-5}), int64_t{248}),
              int64_t{248}
            )
          ),
          "rt_w1d_err_not_u8v_val",
          al_sym("sw")
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("!="),
            sexp(al_sym("and"), sexp(al_sym("or"), al_sym("wh"), al_sym("wo")), int64_t{7}),
            int64_t{0}
          ),
          sexp(al_sym("call-void"), "rt_err_not_num"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("h"),
            sexp(al_sym("sar"), al_sym("wh"), int64_t{3}),
            al_sym("olen"),
            sexp(al_sym("sar"), al_sym("wo"), int64_t{3}),
            al_sym("dlen"),
            sexp(al_sym("$x6"), al_sym("dw"), int64_t{3}),
            al_sym("slen"),
            sexp(al_sym("$x6"), al_sym("sw"), int64_t{3})
          ),
          sexp(
            al_sym("$x11"),
            sexp(
              al_sym("and"),
              sexp(al_sym("!="), al_sym("olen"), int64_t{5}),
              sexp(al_sym("!="), al_sym("olen"), int64_t{16})
            ),
            sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(
            al_sym("$x16"),
            sexp(
              al_sym("or"),
              sexp(al_sym("<"), al_sym("slen"), int64_t{16}),
              sexp(al_sym("<"), al_sym("dlen"), al_sym("olen"))
            ),
            "rt_prim_oob_val"
          ),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("sb"),
              sexp(al_sym("tc-load"), al_sym("sandbox")),
              al_sym("reuse"),
              int64_t{0},
              al_sym("obj"),
              int64_t{0},
              al_sym("dobj"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("dst")), int64_t{5})
            ),
            sexp(
              al_sym("$x15"),
              sexp(
                al_sym("and"),
                sexp(al_sym("!="), al_sym("affine"), int64_t{0}),
                sexp(al_sym("!="), al_sym("sb"), int64_t{2}),
                sexp(
                  al_sym("or"),
                  sexp(
                    al_sym("and"),
                    sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("arena-base")), int64_t{0}),
                    sexp(
                      al_sym("and"),
                      sexp(al_sym("u>="), al_sym("dobj"), sexp(al_sym("tc-load"), al_sym("nursery-start"))),
                      sexp(al_sym("u<"), al_sym("dobj"), sexp(al_sym("tc-load"), al_sym("nursery-end")))
                    )
                  ),
                  sexp(
                    al_sym("=="),
                    sexp(al_sym("call"), "rt_w1d_vec_writable", al_sym("dobj")),
                    int64_t{1}
                  )
                )
              ),
              al_sym("reuse"),
              int64_t{1}
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("sb"), int64_t{2}),
              sexp(
                al_sym("call-void"),
                "rt_w1d_sb_charge",
                sexp(
                  al_sym("+"),
                  int64_t{4},
                  sexp(
                    al_sym("$x13"),
                    al_sym("reuse"),
                    sexp(
                      al_sym("shr"),
                      sexp(al_sym("and"), sexp(al_sym("+"), al_sym("dlen"), int64_t{23}), int64_t{-8}),
                      int64_t{6}
                    ),
                    int64_t{0}
                  )
                )
              )
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("reuse"), int64_t{1}),
              sexp(
                al_sym("set!"),
                al_sym("obj"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("dst")), int64_t{5})
              ),
              sexp(
                al_sym("$x9"),
                sexp(
                  al_sym("total"),
                  sexp(al_sym("and"), sexp(al_sym("+"), al_sym("dlen"), int64_t{23}), int64_t{-8})
                ),
                sexp(al_sym("set!"), al_sym("obj"), sexp(al_sym("call"), "rt_alloc", al_sym("total"))),
                sexp(
                  al_sym("$x9"),
                  sexp(
                    al_sym("dsrc"),
                    sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("dst")), int64_t{5})
                  ),
                  sexp(
                    al_sym("memcpy"),
                    sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("obj"), int64_t{8})),
                    sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("dsrc"), int64_t{8})),
                    sexp(al_sym("-"), al_sym("total"), int64_t{8})
                  ),
                  sexp(
                    al_sym("store"),
                    al_sym("i64"),
                    sexp(al_sym("i64->ptr"), al_sym("obj")),
                    int64_t{0},
                    sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("dsrc"), int64_t{0}), int64_t{-5})
                  )
                )
              )
            ),
            sexp(
              al_sym("let"),
              sexp(
                sexp(
                  al_sym("res"),
                  al_sym("val"),
                  sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("obj"), int64_t{5}))
                )
              ),
              sexp(
                al_sym("$x11"),
                sexp(
                  al_sym("<"),
                  sexp(
                    al_sym("call"),
                    "rt_w1d_sslot_ecb_exec",
                    al_sym("alg"),
                    al_sym("h"),
                    sexp(al_sym("+"), sexp(al_sym("val->i64"), al_sym("src")), int64_t{11}),
                    sexp(al_sym("+"), sexp(al_sym("val->i64"), al_sym("res")), int64_t{11}),
                    al_sym("olen")
                  ),
                  int64_t{0}
                ),
                sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
                sexp(al_sym("ret"), sexp(nullptr))
              ),
              sexp(al_sym("ret"), al_sym("res"))
            )
          )
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_secret_slot_aes128_ecb_into",
      sexp(
        sexp(al_sym("dst"), al_sym("val")),
        sexp(al_sym("h"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("olen"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_sslot_ecb_into",
        int64_t{0},
        int64_t{5},
        al_sym("dst"),
        al_sym("h"),
        al_sym("src"),
        al_sym("olen")
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_fbip_secret_slot_aes128_ecb_into",
      sexp(
        sexp(al_sym("dst"), al_sym("val")),
        sexp(al_sym("h"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("olen"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_sslot_ecb_into",
        int64_t{1},
        int64_t{5},
        al_sym("dst"),
        al_sym("h"),
        al_sym("src"),
        al_sym("olen")
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_secret_slot_aes256_ecb_into",
      sexp(
        sexp(al_sym("dst"), al_sym("val")),
        sexp(al_sym("h"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("olen"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_sslot_ecb_into",
        int64_t{0},
        int64_t{6},
        al_sym("dst"),
        al_sym("h"),
        al_sym("src"),
        al_sym("olen")
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_fbip_secret_slot_aes256_ecb_into",
      sexp(
        sexp(al_sym("dst"), al_sym("val")),
        sexp(al_sym("h"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("olen"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_sslot_ecb_into",
        int64_t{1},
        int64_t{6},
        al_sym("dst"),
        al_sym("h"),
        al_sym("src"),
        al_sym("olen")
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sslot_ecb_word",
      sexp(
        sexp(al_sym("mask5"), al_sym("i64")),
        sexp(al_sym("hv"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("offv"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("wh"),
          sexp(al_sym("val->i64"), al_sym("hv")),
          al_sym("ws"),
          sexp(al_sym("val->i64"), al_sym("src")),
          al_sym("wo"),
          sexp(al_sym("val->i64"), al_sym("offv"))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("!="),
            sexp(al_sym("and"), sexp(al_sym("or"), al_sym("wh"), al_sym("wo")), int64_t{7}),
            int64_t{0}
          ),
          sexp(al_sym("call-void"), "rt_err_not_num"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("tag"),
            sexp(al_sym("and"), al_sym("ws"), int64_t{7}),
            al_sym("slen"),
            int64_t{0},
            al_sym("sbase"),
            int64_t{0}
          ),
          sexp(
            al_sym("if"),
            sexp(al_sym("=="), al_sym("tag"), int64_t{2}),
            sexp(
              al_sym("progn"),
              sexp(
                al_sym("$x10"),
                al_sym("slen"),
                sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("ws"), int64_t{2}), int64_t{8}),
                al_sym("sbase"),
                sexp(al_sym("+"), sexp(al_sym("-"), al_sym("ws"), int64_t{2}), int64_t{16})
              )
            ),
            sexp(
              al_sym("if"),
              sexp(
                al_sym("and"),
                sexp(al_sym("=="), al_sym("tag"), int64_t{5}),
                sexp(
                  al_sym("=="),
                  sexp(al_sym("and"), sexp(al_sym("$x6"), al_sym("ws"), int64_t{-5}), int64_t{248}),
                  int64_t{248}
                )
              ),
              sexp(
                al_sym("progn"),
                sexp(
                  al_sym("$x10"),
                  al_sym("slen"),
                  sexp(al_sym("$x6"), al_sym("ws"), int64_t{3}),
                  al_sym("sbase"),
                  sexp(al_sym("+"), al_sym("ws"), int64_t{11})
                )
              ),
              sexp(
                al_sym("progn"),
                sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
                sexp(al_sym("ret"), sexp(nullptr))
              )
            )
          ),
          sexp(
            al_sym("$x9"),
            sexp(
              al_sym("h"),
              sexp(al_sym("sar"), al_sym("wh"), int64_t{3}),
              al_sym("off"),
              sexp(al_sym("sar"), al_sym("wo"), int64_t{3})
            ),
            sexp(
              al_sym("$x16"),
              sexp(
                al_sym("or"),
                sexp(al_sym("<"), al_sym("off"), int64_t{0}),
                sexp(al_sym("<"), al_sym("slen"), int64_t{16}),
                sexp(al_sym(">"), al_sym("off"), sexp(al_sym("-"), al_sym("slen"), int64_t{16}))
              ),
              "rt_prim_oob_val"
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
              sexp(al_sym("call-void"), "rt_w1d_sb_charge", int64_t{4})
            ),
            sexp(
              al_sym("let"),
              sexp(sexp(al_sym("out16"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16}))),
              sexp(al_sym("$x3"), al_sym("out16"), int64_t{0}, int64_t{0}, int64_t{8}, int64_t{0}),
              sexp(
                al_sym("$x9"),
                sexp(
                  al_sym("rc"),
                  sexp(
                    al_sym("call"),
                    "rt_w1d_sslot_ecb_exec",
                    int64_t{5},
                    al_sym("h"),
                    sexp(al_sym("+"), al_sym("sbase"), al_sym("off")),
                    sexp(al_sym("ptr->i64"), al_sym("out16")),
                    sexp(al_sym("$x12"), al_sym("mask5"), int64_t{5}, int64_t{16})
                  ),
                  al_sym("w"),
                  sexp(al_sym("load"), al_sym("i64"), al_sym("out16"), int64_t{0})
                ),
                sexp(al_sym("store-rel"), al_sym("i64"), al_sym("out16"), int64_t{0}, int64_t{0}),
                sexp(al_sym("store-rel"), al_sym("i64"), al_sym("out16"), int64_t{8}, int64_t{0}),
                sexp(al_sym("fence")),
                sexp(
                  al_sym("$x11"),
                  sexp(al_sym("<"), al_sym("rc"), int64_t{0}),
                  sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_sslot_bad")),
                  sexp(al_sym("ret"), sexp(nullptr))
                ),
                sexp(
                  al_sym("$x12"),
                  al_sym("mask5"),
                  sexp(
                    al_sym("ret"),
                    sexp(
                      al_sym("fix-word"),
                      sexp(
                        al_sym("shl"),
                        sexp(al_sym("and"), al_sym("w"), int64_t{1099511627775LL}),
                        int64_t{3}
                      )
                    )
                  ),
                  sexp(al_sym("tailcall"), "rt_w1d_u64_to_val", al_sym("w"))
                )
              )
            )
          )
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_secret_slot_aes128_ecb_u64",
      sexp(
        sexp(al_sym("hv"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("offv"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_sslot_ecb_word",
        int64_t{0},
        al_sym("hv"),
        al_sym("src"),
        al_sym("offv")
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_secret_slot_aes128_hp_mask5",
      sexp(
        sexp(al_sym("hv"), al_sym("val")),
        sexp(al_sym("src"), al_sym("val")),
        sexp(al_sym("offv"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_sslot_ecb_word",
        int64_t{1},
        al_sym("hv"),
        al_sym("src"),
        al_sym("offv")
      )
    )
  );
}

/// Native fast stack-only HKDF-SHA256 expand and TLS 1.3 HKDF-Expand-Label string builtins.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hkdf_builtins() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_hkdf_expand_slow",
      sexp(
        sexp(al_sym("prk"), al_sym("val")),
        sexp(al_sym("info"), al_sym("val")),
        sexp(al_sym("olen"), al_sym("i64"))
      ),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("p0"),
            sexp(
              al_sym("$x6"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("prk")), int64_t{2}),
              int64_t{8}
            ),
            al_sym("i0"),
            sexp(
              al_sym("$x6"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("info")), int64_t{2}),
              int64_t{8}
            )
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sb_charge",
            sexp(
              al_sym("+"),
              int64_t{2},
              sexp(
                al_sym("shr"),
                sexp(
                  al_sym("+"),
                  sexp(
                    al_sym("if"),
                    sexp(al_sym(">"), al_sym("p0"), int64_t{64}),
                    al_sym("p0"),
                    int64_t{0}
                  ),
                  sexp(
                    al_sym("*"),
                    sexp(al_sym("shr"), sexp(al_sym("+"), al_sym("olen"), int64_t{31}), int64_t{5}),
                    sexp(al_sym("+"), al_sym("i0"), int64_t{64})
                  )
                ),
                int64_t{6}
              )
            )
          )
        )
      ),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", al_sym("olen"))),
          sexp(
            al_sym("$x2"),
            al_sym("pk"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("prk")), int64_t{2}),
            al_sym("ik"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("info")), int64_t{2})
          )
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("<"),
            sexp(
              al_sym("call"),
              "rt_zc_hkdf_sha256_expand_raw",
              sexp(al_sym("+"), al_sym("pk"), int64_t{16}),
              sexp(al_sym("$x6"), al_sym("pk"), int64_t{8}),
              sexp(al_sym("+"), al_sym("ik"), int64_t{16}),
              sexp(al_sym("$x6"), al_sym("ik"), int64_t{8}),
              sexp(
                al_sym("+"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2}),
                int64_t{16}
              ),
              al_sym("olen")
            ),
            int64_t{0}
          ),
          sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_hkdf_bad_arg")),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(al_sym("ret"), al_sym("out"))
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_hkdf_sha256_expand",
      sexp(
        sexp(al_sym("prk"), al_sym("val")),
        sexp(al_sym("info"), al_sym("val")),
        sexp(al_sym("olenv"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("wp"),
          sexp(al_sym("val->i64"), al_sym("prk")),
          al_sym("wi"),
          sexp(al_sym("val->i64"), al_sym("info")),
          al_sym("wo"),
          sexp(al_sym("val->i64"), al_sym("olenv"))
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wp"), int64_t{7}), int64_t{2}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wi"), int64_t{7}), int64_t{2})
          ),
          "rt_w1d_err_not_str_val"
        ),
        sexp(
          al_sym("$x11"),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wo"), int64_t{7}), int64_t{0}),
          sexp(al_sym("call-void"), "rt_err_not_num"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x9"),
          sexp(al_sym("olen"), sexp(al_sym("sar"), al_sym("wo"), int64_t{3})),
          sexp(
            al_sym("$x11"),
            sexp(
              al_sym("or"),
              sexp(al_sym("<"), al_sym("olen"), int64_t{0}),
              sexp(al_sym(">"), al_sym("olen"), int64_t{8160})
            ),
            sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_hkdf_bad_arg")),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("total"),
              sexp(al_sym("and"), sexp(al_sym("+"), al_sym("olen"), int64_t{24}), int64_t{-8}),
              al_sym("hp0"),
              sexp(al_sym("hp-get")),
              al_sym("nxt"),
              sexp(al_sym("+"), al_sym("hp0"), al_sym("total"))
            ),
            sexp(
              al_sym("$x16"),
              sexp(
                al_sym("or"),
                sexp(al_sym(">"), al_sym("olen"), int64_t{256}),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
                sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
                sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
                sexp(al_sym("u>"), al_sym("nxt"), sexp(al_sym("hl-get")))
              ),
              "rt_w1d_hkdf_expand_slow",
              al_sym("prk"),
              al_sym("info"),
              al_sym("olen")
            ),
            sexp(al_sym("hp-set"), al_sym("nxt")),
            sexp(
              al_sym("let"),
              sexp(
                sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0"))),
                sexp(
                  al_sym("$x2"),
                  al_sym("pk"),
                  sexp(al_sym("-"), al_sym("wp"), int64_t{2}),
                  al_sym("ik"),
                  sexp(al_sym("-"), al_sym("wi"), int64_t{2})
                )
              ),
              sexp(
                al_sym("$x3"),
                al_sym("op"),
                int64_t{0},
                sexp(al_sym("or"), sexp(al_sym("shl"), al_sym("total"), int64_t{8}), int64_t{16}),
                int64_t{8},
                al_sym("olen"),
                sexp(al_sym("-"), al_sym("total"), int64_t{8}),
                int64_t{0}
              ),
              sexp(
                al_sym("$x11"),
                sexp(
                  al_sym("<"),
                  sexp(
                    al_sym("call"),
                    "rt_zc_hkdf_sha256_expand_raw",
                    sexp(al_sym("+"), al_sym("pk"), int64_t{16}),
                    sexp(al_sym("$x6"), al_sym("pk"), int64_t{8}),
                    sexp(al_sym("+"), al_sym("ik"), int64_t{16}),
                    sexp(al_sym("$x6"), al_sym("ik"), int64_t{8}),
                    sexp(al_sym("+"), al_sym("hp0"), int64_t{16}),
                    al_sym("olen")
                  ),
                  int64_t{0}
                ),
                sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_hkdf_bad_arg")),
                sexp(al_sym("ret"), sexp(nullptr))
              ),
              sexp(
                al_sym("ret"),
                sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("hp0"), int64_t{2}))
              )
            )
          )
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_hkdf_expand_label_slow",
      sexp(
        sexp(al_sym("sec"), al_sym("val")),
        sexp(al_sym("lbl"), al_sym("val")),
        sexp(al_sym("ctx"), al_sym("val")),
        sexp(al_sym("olen"), al_sym("i64"))
      ),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("s0"),
            sexp(
              al_sym("$x6"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("sec")), int64_t{2}),
              int64_t{8}
            ),
            al_sym("l0"),
            sexp(
              al_sym("$x6"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("lbl")), int64_t{2}),
              int64_t{8}
            ),
            al_sym("c0"),
            sexp(
              al_sym("$x6"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("ctx")), int64_t{2}),
              int64_t{8}
            )
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sb_charge",
            sexp(
              al_sym("+"),
              int64_t{3},
              sexp(
                al_sym("shr"),
                sexp(
                  al_sym("+"),
                  sexp(
                    al_sym("if"),
                    sexp(al_sym(">"), al_sym("s0"), int64_t{64}),
                    al_sym("s0"),
                    int64_t{0}
                  ),
                  sexp(
                    al_sym("*"),
                    sexp(al_sym("shr"), sexp(al_sym("+"), al_sym("olen"), int64_t{31}), int64_t{5}),
                    sexp(al_sym("+"), sexp(al_sym("+"), al_sym("l0"), al_sym("c0")), int64_t{74})
                  )
                ),
                int64_t{6}
              )
            )
          )
        )
      ),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", al_sym("olen"))),
          sexp(al_sym("args"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64})),
          sexp(
            al_sym("$x2"),
            al_sym("sk"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("sec")), int64_t{2}),
            al_sym("lk"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("lbl")), int64_t{2}),
            al_sym("ck"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("ctx")), int64_t{2})
          )
        ),
        sexp(
          al_sym("$x3"),
          al_sym("args"),
          int64_t{0},
          sexp(al_sym("+"), al_sym("sk"), int64_t{16}),
          int64_t{8},
          sexp(al_sym("$x6"), al_sym("sk"), int64_t{8}),
          int64_t{16},
          sexp(al_sym("+"), al_sym("lk"), int64_t{16}),
          int64_t{24},
          sexp(al_sym("$x6"), al_sym("lk"), int64_t{8}),
          int64_t{32},
          sexp(al_sym("+"), al_sym("ck"), int64_t{16}),
          int64_t{40},
          sexp(al_sym("$x6"), al_sym("ck"), int64_t{8}),
          int64_t{48},
          sexp(
            al_sym("+"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2}),
            int64_t{16}
          ),
          int64_t{56},
          al_sym("olen")
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("<"),
            sexp(al_sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", al_sym("args")),
            int64_t{0}
          ),
          sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_hkdf_bad_arg")),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(al_sym("ret"), al_sym("out"))
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_hkdf_sha256_expand_label",
      sexp(
        sexp(al_sym("sec"), al_sym("val")),
        sexp(al_sym("lbl"), al_sym("val")),
        sexp(al_sym("ctx"), al_sym("val")),
        sexp(al_sym("olenv"), al_sym("val"))
      ),
      al_sym("val"),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("ws"),
          sexp(al_sym("val->i64"), al_sym("sec")),
          al_sym("wl"),
          sexp(al_sym("val->i64"), al_sym("lbl")),
          al_sym("wc"),
          sexp(al_sym("val->i64"), al_sym("ctx")),
          al_sym("wo"),
          sexp(al_sym("val->i64"), al_sym("olenv"))
        ),
        sexp(
          al_sym("$x16"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("ws"), int64_t{7}), int64_t{2}),
            sexp(
              al_sym("or"),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wl"), int64_t{7}), int64_t{2}),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wc"), int64_t{7}), int64_t{2})
            )
          ),
          "rt_w1d_err_not_str_val"
        ),
        sexp(
          al_sym("$x11"),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wo"), int64_t{7}), int64_t{0}),
          sexp(al_sym("call-void"), "rt_err_not_num"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("olen"),
            sexp(al_sym("sar"), al_sym("wo"), int64_t{3}),
            al_sym("sk"),
            sexp(al_sym("-"), al_sym("ws"), int64_t{2}),
            al_sym("lk"),
            sexp(al_sym("-"), al_sym("wl"), int64_t{2}),
            al_sym("ck"),
            sexp(al_sym("-"), al_sym("wc"), int64_t{2}),
            al_sym("llen"),
            sexp(al_sym("$x6"), al_sym("lk"), int64_t{8}),
            al_sym("clen"),
            sexp(al_sym("$x6"), al_sym("ck"), int64_t{8})
          ),
          sexp(
            al_sym("$x11"),
            sexp(
              al_sym("or"),
              sexp(al_sym("<"), al_sym("olen"), int64_t{0}),
              sexp(al_sym(">"), al_sym("olen"), int64_t{8160}),
              sexp(al_sym("<"), al_sym("llen"), int64_t{1}),
              sexp(al_sym(">"), al_sym("llen"), int64_t{249}),
              sexp(al_sym(">"), al_sym("clen"), int64_t{255})
            ),
            sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_hkdf_bad_arg")),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("total"),
              sexp(al_sym("and"), sexp(al_sym("+"), al_sym("olen"), int64_t{24}), int64_t{-8}),
              al_sym("hp0"),
              sexp(al_sym("hp-get")),
              al_sym("nxt"),
              sexp(al_sym("+"), al_sym("hp0"), al_sym("total"))
            ),
            sexp(
              al_sym("$x16"),
              sexp(
                al_sym("or"),
                sexp(al_sym(">"), al_sym("olen"), int64_t{256}),
                sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
                sexp(al_sym("!="), sexp(al_sym("tc-load"), al_sym("arena-depth")), int64_t{0}),
                sexp(al_sym("u<"), al_sym("nxt"), al_sym("hp0")),
                sexp(al_sym("u>"), al_sym("nxt"), sexp(al_sym("hl-get")))
              ),
              "rt_w1d_hkdf_expand_label_slow",
              al_sym("sec"),
              al_sym("lbl"),
              al_sym("ctx"),
              al_sym("olen")
            ),
            sexp(al_sym("hp-set"), al_sym("nxt")),
            sexp(
              al_sym("let"),
              sexp(
                sexp(al_sym("op"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("hp0"))),
                sexp(al_sym("args"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64}))
              ),
              sexp(
                al_sym("$x3"),
                al_sym("op"),
                int64_t{0},
                sexp(al_sym("or"), sexp(al_sym("shl"), al_sym("total"), int64_t{8}), int64_t{16}),
                int64_t{8},
                al_sym("olen"),
                sexp(al_sym("-"), al_sym("total"), int64_t{8}),
                int64_t{0}
              ),
              sexp(
                al_sym("$x3"),
                al_sym("args"),
                int64_t{0},
                sexp(al_sym("+"), al_sym("sk"), int64_t{16}),
                int64_t{8},
                sexp(al_sym("$x6"), al_sym("sk"), int64_t{8}),
                int64_t{16},
                sexp(al_sym("+"), al_sym("lk"), int64_t{16}),
                int64_t{24},
                al_sym("llen"),
                int64_t{32},
                sexp(al_sym("+"), al_sym("ck"), int64_t{16}),
                int64_t{40},
                al_sym("clen"),
                int64_t{48},
                sexp(al_sym("+"), al_sym("hp0"), int64_t{16}),
                int64_t{56},
                al_sym("olen")
              ),
              sexp(
                al_sym("$x11"),
                sexp(
                  al_sym("<"),
                  sexp(al_sym("call"), "rt_zc_hkdf_sha256_expand_label_raw", al_sym("args")),
                  int64_t{0}
                ),
                sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_hkdf_bad_arg")),
                sexp(al_sym("ret"), sexp(nullptr))
              ),
              sexp(
                al_sym("ret"),
                sexp(al_sym("i64->val"), sexp(al_sym("or"), al_sym("hp0"), int64_t{2}))
              )
            )
          )
        )
      )
    )
  );
}

/// Constant-time keyed HMAC-SHA384 midstate builtins (`bytes-hmac-sha384-init`, `bytes-hmac-sha384-mac`), parsed
/// from a compact source string for zero static .bss growth. Uses AVX-512VL / BMI2 / ARMv8.2 SHA-512 leaves + SW fallback.
/// Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac384_routines_0() {
  return al_list(
    int64_t{31078196345532968LL},
    int64_t{33600475964252261LL},
    int64_t{15025275005789233LL},
    int64_t{32487735572771377LL},
    int64_t{11303117550020191LL},
    int64_t{11666318468084851LL},
    int64_t{27619970328569888LL},
    int64_t{30511586957355884LL},
    int64_t{12701735112960800LL},
    int64_t{27347191335493694LL},
    int64_t{31364808069772404LL},
    int64_t{9052710647199079LL},
    int64_t{17206429805340968LL},
    int64_t{28746063345166368LL},
    int64_t{11593388733505644LL},
    int64_t{17214093201582112LL},
    int64_t{30518463015952445LL},
    int64_t{29400251390632480LL},
    int64_t{30507458488251745LL},
    int64_t{33321109838062447LL},
    int64_t{11294330311488888LL},
    int64_t{15315364513739888LL},
    int64_t{27619910137094196LL},
    int64_t{31642984422337388LL},
    int64_t{32132265940164649LL},
    int64_t{11294360224756837LL},
    int64_t{9074411871168105LL},
    int64_t{30511586794692904LL},
    int64_t{9052485929480736LL},
    int64_t{17237216130918696LL},
    int64_t{9126412000897056LL},
    int64_t{27417917472928290LL},
    int64_t{31362892174602549LL},
    int64_t{9701439369866083LL},
    int64_t{17501418159089696LL},
    int64_t{11668511855490665LL},
    int64_t{9128284775014944LL},
    int64_t{9052490224463979LL},
    int64_t{11585732068340264LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{32474506253000564LL},
    int64_t{27689216896229736LL},
    int64_t{9045078373003116LL},
    int64_t{9125312501675123LL},
    int64_t{31369239078709614LL},
    int64_t{9605769224352885LL},
    int64_t{26850286406431858LL},
    int64_t{29400251104324968LL},
    int64_t{27411233778447201LL},
    int64_t{11294331423121252LL},
    int64_t{33258166199066665LL},
    int64_t{32757922264607841LL},
    int64_t{29114441382720116LL},
    int64_t{31364807818109301LL},
    int64_t{11661911921026418LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{30506449962950516LL},
    int64_t{11294331389637471LL},
    int64_t{32125669814329700LL},
    int64_t{27423367785373556LL},
    int64_t{15819092153032547LL},
    int64_t{32474507056930612LL},
    int64_t{32132265939640948LL},
    int64_t{30515219325285477LL},
    int64_t{31369239078709545LL},
    int64_t{9605769224352885LL},
    int64_t{34166633993827442LL},
    int64_t{27423367786358132LL},
    int64_t{15819092153032547LL},
    int64_t{9698145380949812LL},
    int64_t{9140675751192608LL},
    int64_t{33249408412574070LL},
    int64_t{16176170359876705LL},
    int64_t{33258166958893088LL},
    int64_t{14696524431584353LL},
    int64_t{9052457361828640LL},
    int64_t{11294416198706216LL},
    int64_t{28268861235150113LL},
    int64_t{9052515998594848LL},
    int64_t{26868156335139122LL},
    int64_t{32213927062679927LL},
    int64_t{32777951110983263LL},
    int64_t{11578322932096882LL},
    int64_t{11294425974319136LL},
    int64_t{31639718939619432LL},
    int64_t{30434659903301421LL},
    int64_t{12785568557591913LL},
    int64_t{33898081618781543LL},
    int64_t{31639684763885684LL},
    int64_t{11585769662652464LL},
    int64_t{11294683358308384LL},
    int64_t{27432954505817896LL},
    int64_t{11659674120626284LL},
    int64_t{9119801085536553LL},
    int64_t{17237216131706664LL},
    int64_t{31362664612767776LL},
    int64_t{28268862493451361LL},
    int64_t{11595587761237858LL},
    int64_t{32695216228083744LL},
    int64_t{9117568898706787LL},
    int64_t{28197394158285409LL},
    int64_t{13546161100320869LL},
    int64_t{30997691473862697LL},
    int64_t{11593733386564728LL},
    int64_t{33898081971152928LL},
    int64_t{11586023942004852LL},
    int64_t{31075975797155872LL},
    int64_t{17214093201582112LL},
    int64_t{30449202658549821LL},
    int64_t{31069394530754927LL},
    int64_t{14109111321846372LL},
    int64_t{9069287908581417LL},
    int64_t{33816751962614568LL},
    int64_t{30248802588303414LL},
    int64_t{11585795079615008LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{32474506253000564LL},
    int64_t{29117685289934690LL},
    int64_t{14109118564409957LL},
    int64_t{11294674819164192LL},
    int64_t{9135169506927987LL},
    int64_t{13827666186616360LL},
    int64_t{9060435913947186LL},
    int64_t{11585731040389424LL},
    int64_t{32762642567276841LL},
    int64_t{11294683626938401LL},
    int64_t{32125669998354787LL},
    int64_t{27408017925562228LL},
    int64_t{13827605928045676LL},
    int64_t{11294360224741426LL},
    int64_t{11294657622274672LL},
    int64_t{9135178327617640LL},
    int64_t{10177217761146990LL},
    int64_t{14696524061619064LL},
    int64_t{29309073529781805LL},
    int64_t{14390614882332784LL},
    int64_t{9068910287665464LL},
    int64_t{14694084387549745LL},
    int64_t{28555588823232544LL},
    int64_t{9135246979113332LL},
    int64_t{33282411122288936LL},
    int64_t{9133020994890849LL},
    int64_t{11585769310285928LL},
    int64_t{28547892241836329LL},
    int64_t{27992639003437684LL},
    int64_t{11294675020292210LL},
    int64_t{9114278953774177LL},
    int64_t{11294360225592626LL},
    int64_t{9133043677689449LL},
    int64_t{31593561262025000LL},
    int64_t{30506457592001140LL},
    int64_t{11294407691681325LL},
    int64_t{32125669814329700LL},
    int64_t{27417917471874932LL},
    int64_t{9700344149063731LL},
    int64_t{29317516172536105LL},
    int64_t{9133043677687907LL},
    int64_t{31593561262025000LL},
    int64_t{30506457592001140LL},
    int64_t{11294407691681325LL},
    int64_t{32125669814329700LL},
    int64_t{27423367785373556LL},
    int64_t{32778015450816355LL},
    int64_t{9052456015700595LL},
    int64_t{30240006584411176LL},
    int64_t{27432987451533344LL},
    int64_t{9064607553301868LL},
    int64_t{11595587761300843LL},
    int64_t{9054650597665568LL},
    int64_t{9052511983922031LL},
    int64_t{10177218917788779LL},
    int64_t{15798244493768312LL},
    int64_t{12710493725597737LL},
    int64_t{17501392070912032LL},
    int64_t{32780217440548457LL},
    int64_t{31640784242614313LL},
    int64_t{27425583061295967LL},
    int64_t{29308806201155684LL},
    int64_t{31279083688063075LL},
    int64_t{31362642012757872LL},
    int64_t{9064607551349857LL},
    int64_t{11600058670670696LL},
    int64_t{11294360341604896LL},
    int64_t{32774381926380911LL},
    int64_t{12723782249095282LL},
    int64_t{12147543822856254LL},
    int64_t{11600058670608160LL},
    int64_t{28548991753464105LL},
    int64_t{27992605923308397LL},
    int64_t{31091381873680498LL},
    int64_t{11593388988637283LL},
    int64_t{11294360476987680LL},
    int64_t{30153273841313385LL},
    int64_t{15817785274688876LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{26795309717874803LL},
    int64_t{31642983152968050LL},
    int64_t{11294657588521760LL},
    int64_t{15315364513739888LL},
    int64_t{9052770526240820LL},
    int64_t{28826068683667508LL},
    int64_t{28548180006021152LL},
    int64_t{30724891056545902LL},
    int64_t{32405328270421349LL},
    int64_t{14696524061635171LL},
    int64_t{30153498459913773LL},
    int64_t{31073763766315376LL},
    int64_t{29404411799873833LL},
    int64_t{9073342294617193LL},
    int64_t{9052520591728746LL},
    int64_t{30161941376279592LL},
    int64_t{28254628854898807LL},
    int64_t{27992604846483744LL},
    int64_t{11294360228995186LL},
    int64_t{29590492638311539LL},
    int64_t{32216172403373110LL},
    int64_t{13827949525671979LL},
    int64_t{11294639246620722LL},
    int64_t{9138501244317560LL},
    int64_t{9052456992338031LL},
    int64_t{9118741425320744LL},
    int64_t{32197493457696361LL},
    int64_t{32210709204986400LL},
    int64_t{26863719606086432LL},
    int64_t{10177217756211555LL},
    int64_t{15798238874645112LL},
    int64_t{30792291960498473LL},
    int64_t{32780217445085283LL},
    int64_t{14696211842408560LL},
    int64_t{27986305084825641LL},
    int64_t{32216172403390832LL},
    int64_t{9130844743475243LL},
    int64_t{9137393137955894LL},
    int64_t{27412096730346550LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{13850966339313508LL},
    int64_t{30227152718946098LL},
    int64_t{31653245115966067LL},
    int64_t{17501418159089696LL},
    int64_t{32197493457696361LL},
    int64_t{27910141289504809LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{15025275005789233LL},
    int64_t{27988533991911985LL},
    int64_t{32774414938567531LL},
    int64_t{31653245115968370LL},
    int64_t{12147542593910304LL},
    int64_t{17501418159089696LL},
    int64_t{32197493457696361LL},
    int64_t{9052520591728681LL},
    int64_t{30506375987603761LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{34444831894102367LL},
    int64_t{28839512992871013LL},
    int64_t{14109424502382626LL},
    int64_t{28554489311606325LL},
    int64_t{11586054208299124LL},
    int64_t{32132265939642665LL},
    int64_t{9118724144788847LL},
    int64_t{28201886443401762LL},
    int64_t{32474502762686559LL},
    int64_t{30785450347290984LL},
    int64_t{9701409622549345LL},
    int64_t{9068188396955680LL},
    int64_t{9130813252727923LL},
    int64_t{33054757356924013LL},
    int64_t{11586010939875188LL},
    int64_t{30443417207141920LL},
    int64_t{28754600427943013LL},
    int64_t{11294407691673648LL},
    int64_t{15315236586352492LL},
    int64_t{12723782249095220LL},
    int64_t{33258167076155454LL},
    int64_t{14696524431584353LL},
    int64_t{9114351732795424LL},
    int64_t{32474507024560674LL},
    int64_t{29378066756493672LL},
    int64_t{32483290449862519LL},
    int64_t{11593388732786978LL},
    int64_t{29590522497081385LL},
    int64_t{13924370546177078LL},
    int64_t{13623087319097394LL},
    int64_t{9126412000897056LL},
    int64_t{28201886443401762LL},
    int64_t{14127854172795743LL},
    int64_t{27422259685058655LL},
    int64_t{9052456015262567LL},
    int64_t{32774381958820648LL},
    int64_t{31362935157170290LL},
    int64_t{11593466209395043LL},
    int64_t{30236992501981225LL},
    int64_t{31569317215891488LL},
    int64_t{32197493457121908LL},
    int64_t{11294360225461792LL},
    int64_t{32774381959934067LL},
    int64_t{12723782249095282LL},
    int64_t{32777680494817342LL},
    int64_t{33816751962138992LL},
    int64_t{33258167041990706LL},
    int64_t{14696524431584353LL},
    int64_t{9114351732795424LL},
    int64_t{32474507024560674LL},
    int64_t{30222491686625640LL},
    int64_t{32492149688314146LL},
    int64_t{28552570920251424LL},
    int64_t{11595695263870559LL},
    int64_t{30522912702734377LL},
    int64_t{15249359641258016LL},
    int64_t{11294623291416628LL},
    int64_t{9073342294552161LL},
    int64_t{13846289219677293LL},
    int64_t{9074411871152434LL},
    int64_t{30511586794692904LL},
    int64_t{11585760719877152LL},
    int64_t{11294683358308384LL},
    int64_t{31560873343479080LL},
    int64_t{14696524061635188LL},
    int64_t{30716448413335085LL},
    int64_t{31647415520536944LL},
    int64_t{29598992378916896LL},
    int64_t{32216172773323830LL},
    int64_t{32780217439954976LL},
    int64_t{15253664035925855LL},
    int64_t{29598991149246761LL},
    int64_t{30716219852595302LL},
    int64_t{11597881122121068LL},
    int64_t{31075975797155872LL},
    int64_t{32210693289027616LL},
    int64_t{9116486679928933LL},
    int64_t{9052511983908969LL},
    int64_t{9060115054092909LL},
    int64_t{9117568898725416LL},
    int64_t{15878186523260456LL},
    int64_t{31645182289391904LL},
    int64_t{9052456132571764LL},
    int64_t{28554795668436520LL},
    int64_t{29590483830712352LL},
    int64_t{30716133836398648LL},
    int64_t{9066783879949410LL},
    int64_t{9117568898725416LL},
    int64_t{15878186523260456LL},
    int64_t{31645182289391904LL},
    int64_t{11585786774319732LL},
    int64_t{32210693289027616LL},
    int64_t{9116486679928933LL},
    int64_t{9052511983908969LL},
    int64_t{14129963169768045LL},
    int64_t{28254628860012576LL},
    int64_t{29590483830712352LL},
    int64_t{30716133836398648LL},
    int64_t{11595669214229616LL},
    int64_t{31371761667285033LL},
    int64_t{27977580848113010LL},
    int64_t{11600058667002144LL},
    int64_t{14672344540933408LL},
    int64_t{27425584370425912LL},
    int64_t{9116486679928932LL},
    int64_t{9052511983908969LL},
    int64_t{15819912659628141LL},
    int64_t{14487320499595561LL},
    int64_t{15235294494354720LL},
    int64_t{15516549451423796LL},
    int64_t{9060216871067698LL},
    int64_t{9060114195030064LL},
    int64_t{13564813198243385LL},
    int64_t{14127835898716212LL},
    int64_t{9060191385432096LL},
    int64_t{15323212660564520LL},
    int64_t{11600067608780852LL},
    int64_t{31369548449982761LL},
    int64_t{9119801085554279LL},
    int64_t{31073763799875112LL},
    int64_t{28548991753465888LL},
    int64_t{27704533961433965LL},
    int64_t{32216173561015148LL},
    int64_t{11586028169882912LL},
    int64_t{28555886338058272LL},
    int64_t{12229268422008948LL},
    int64_t{30716418213440800LL},
    int64_t{32695215897601388LL},
    int64_t{15878186523850098LL},
    int64_t{9056849616252960LL},
    int64_t{28548188595171633LL},
    int64_t{33816751962138990LL},
    int64_t{9125312506699828LL},
    int64_t{14127764196387949LL},
    int64_t{31371760358140216LL},
    int64_t{9064607551350130LL},
    int64_t{13846289169801837LL},
    int64_t{32413740916809778LL},
    int64_t{15315236604243828LL},
    int64_t{9125312506699828LL},
    int64_t{32477546799968817LL},
    int64_t{11294407692149111LL},
    int64_t{9054650597402739LL},
    int64_t{14127764196387949LL},
    int64_t{11585730973280568LL},
    int64_t{30506375987603753LL},
    int64_t{32474576057409644LL},
    int64_t{27689216896229736LL},
    int64_t{27408022068490092LL},
    int64_t{9044798224038006LL},
    int64_t{32774414943679603LL},
    int64_t{9064607553301874LL},
    int64_t{12701736219992685LL},
    int64_t{11294361420242993LL},
    int64_t{9130821838665764LL},
    int64_t{28254628854898736LL},
    int64_t{27704532800006432LL},
    int64_t{15797959968975724LL},
    int64_t{9117568898705440LL},
    int64_t{30507518316000873LL},
    int64_t{15253662942634091LL},
    int64_t{9117568898705440LL},
    int64_t{30507518316000873LL},
    int64_t{14109110210469995LL},
    int64_t{28254628854898740LL},
    int64_t{27704532800006432LL},
    int64_t{9052503410764652LL},
    int64_t{27425583061283379LL},
    int64_t{30716181084708964LL},
    int64_t{11595669213768802LL},
    int64_t{31362642009404448LL},
    int64_t{9064607551349857LL},
    int64_t{13568112727974509LL},
    int64_t{30506375987603753LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{34444831894102367LL},
    int64_t{28839512992871013LL},
    int64_t{9125312506699810LL},
    int64_t{32132265940628017LL},
    int64_t{14696524061635685LL},
    int64_t{11294648932122157LL},
    int64_t{26868170511905391LL},
    int64_t{11585769314083439LL},
    int64_t{31569315986221353LL},
    int64_t{28548142445392495LL},
    int64_t{31075975797155872LL},
    int64_t{28548991753464105LL},
    int64_t{27992606007911277LL},
    int64_t{9133043683106930LL}
  );
}

/// Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-hmac384-routines` (in `.text`, zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac384_routines_1() {
  return al_list(
    int64_t{28826068683666486LL},
    int64_t{30519282718615584LL},
    int64_t{11602262268866149LL},
    int64_t{11294430269286432LL},
    int64_t{32202991148753518LL},
    int64_t{15516782239182112LL},
    int64_t{30506375987603753LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{14127854172795743LL},
    int64_t{28815396952629855LL},
    int64_t{9132970713555564LL},
    int64_t{28746054750990445LL},
    int64_t{11294361420243052LL},
    int64_t{31367005717423475LL},
    int64_t{9126395119149171LL},
    int64_t{11585731040404078LL},
    int64_t{11949927976935465LL},
    int64_t{9127481729099808LL},
    int64_t{9056849616975465LL},
    int64_t{31367007008287853LL},
    int64_t{31645216497281395LL},
    int64_t{9133043677688436LL},
    int64_t{31593561262025000LL},
    int64_t{30716142190359156LL},
    int64_t{11586049812734064LL},
    int64_t{9062690838814761LL},
    int64_t{9054650597928820LL},
    int64_t{14127764196387949LL},
    int64_t{27689454040787256LL},
    int64_t{31632363056408608LL},
    int64_t{32202991148741686LL},
    int64_t{13851786879136800LL},
    int64_t{27689479877699881LL},
    int64_t{31632363056408608LL},
    int64_t{30514141288477750LL},
    int64_t{11596688530568224LL},
    int64_t{29598992110067753LL},
    int64_t{28554455421558886LL},
    int64_t{9052494805147757LL},
    int64_t{31351612684509233LL},
    int64_t{16932618224871456LL},
    int64_t{13846289202901536LL},
    int64_t{9062386113718578LL},
    int64_t{9052456016163890LL},
    int64_t{17237216130918696LL},
    int64_t{9052494523166240LL},
    int64_t{33530850287383336LL},
    int64_t{14390882231218281LL},
    int64_t{30724891056091186LL},
    int64_t{30716456751820133LL},
    int64_t{32215863036439650LL},
    int64_t{9069223420849781LL},
    int64_t{30514141288474928LL},
    int64_t{11585790788398624LL},
    int64_t{17495568178292768LL},
    int64_t{11593389877588512LL},
    int64_t{31634518895831072LL},
    int64_t{9125312506699897LL},
    int64_t{28554456332529773LL},
    int64_t{33816751962138989LL},
    int64_t{9125312506699828LL},
    int64_t{15817785274623346LL},
    int64_t{32210693283913769LL},
    int64_t{30716181084708965LL},
    int64_t{9129666496130146LL},
    int64_t{11294361184594280LL},
    int64_t{29590492638311539LL},
    int64_t{30236992501462070LL},
    int64_t{9129666491918368LL},
    int64_t{27689479877699896LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{26795309717874803LL},
    int64_t{30511857629097058LL},
    int64_t{11294674735276066LL},
    int64_t{15315364513739888LL},
    int64_t{11658587297095732LL},
    int64_t{9126385140526624LL},
    int64_t{30724891056107627LL},
    int64_t{30716456751820133LL},
    int64_t{32215863036439650LL},
    int64_t{9069223420849781LL},
    int64_t{11602262268848432LL},
    int64_t{11294430269286432LL},
    int64_t{33539640823652457LL},
    int64_t{16932618208307560LL},
    int64_t{9052520624187680LL},
    int64_t{9118741425320744LL},
    int64_t{30507518316000873LL},
    int64_t{32477546803699819LL},
    int64_t{11294407692149111LL},
    int64_t{15315236586352492LL},
    int64_t{29590548221468724LL},
    int64_t{33816751962138921LL},
    int64_t{11602185898963762LL},
    int64_t{14768795476306217LL},
    int64_t{14672344540933408LL},
    int64_t{9052520591728696LL},
    int64_t{9118741425320744LL},
    int64_t{30507518316000873LL},
    int64_t{11294390441025643LL},
    int64_t{14696555088409442LL},
    int64_t{11585795348771104LL},
    int64_t{31634518895831072LL},
    int64_t{11294674735276153LL},
    int64_t{31651779396662384LL},
    int64_t{9052503477875316LL},
    int64_t{27412096730346550LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{13850966339313508LL},
    int64_t{26867028004593458LL},
    int64_t{32197493456530534LL},
    int64_t{17501418159089696LL},
    int64_t{30507518316000873LL},
    int64_t{30511585933928811LL},
    int64_t{10177217760881440LL},
    int64_t{13546434898966904LL},
    int64_t{30515194881384489LL},
    int64_t{9122786423873637LL},
    int64_t{32777713473894452LL},
    int64_t{14696523931939439LL},
    int64_t{17501150830471200LL},
    int64_t{9054650597799024LL},
    int64_t{29944578013689199LL},
    int64_t{29590233711784224LL},
    int64_t{31632363056408608LL},
    int64_t{27425583061283894LL},
    int64_t{32405030944972900LL},
    int64_t{11585731879268963LL},
    int64_t{9063491111757856LL},
    int64_t{9052456016683113LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{28536034978527071LL},
    int64_t{31369502585218145LL},
    int64_t{32404954441671263LL},
    int64_t{28552570920268387LL},
    int64_t{28554489311620703LL},
    int64_t{12723782249095284LL},
    int64_t{31287842137273918LL},
    int64_t{31348676205944946LL},
    int64_t{11585730956520034LL},
    int64_t{33055108365297961LL},
    int64_t{32125669881047412LL},
    int64_t{32784560712474484LL},
    int64_t{27973145224770405LL},
    int64_t{14698492117676895LL},
    int64_t{11294331136732511LL},
    int64_t{13903824384455464LL},
    int64_t{11659639894587442LL},
    int64_t{33249675942111264LL},
    int64_t{27432953242545249LL},
    int64_t{9070387420209260LL},
    int64_t{27432987456141096LL},
    int64_t{9064607553301868LL},
    int64_t{14128060649534579LL},
    int64_t{11294653590546744LL},
    int64_t{15315364513341814LL},
    int64_t{11585998340038708LL},
    int64_t{9066785351673888LL},
    int64_t{17206429806128936LL},
    int64_t{33531137949247520LL},
    int64_t{11595587756957811LL},
    int64_t{27347191670581280LL},
    int64_t{15516778241221742LL},
    int64_t{9605510365061161LL},
    int64_t{26850286406431858LL},
    int64_t{32773617136857701LL},
    int64_t{27433225055138655LL},
    int64_t{33816751962137196LL},
    int64_t{9074411871155761LL},
    int64_t{12710492769887272LL},
    int64_t{9052494524282656LL},
    int64_t{11602262268848440LL},
    int64_t{13923525718057504LL},
    int64_t{26849392886046564LL},
    int64_t{26797538772346995LL},
    int64_t{9698188078637410LL},
    int64_t{9069287908581417LL},
    int64_t{29317516294645800LL},
    int64_t{9052779148946800LL},
    int64_t{30513819036772716LL},
    int64_t{30997609856722733LL},
    int64_t{29308767306806392LL},
    int64_t{11585769695096944LL},
    int64_t{11294683358308384LL},
    int64_t{27432954505817896LL},
    int64_t{11659674120626284LL},
    int64_t{9119801085536553LL},
    int64_t{17237216131706664LL},
    int64_t{31362664612767776LL},
    int64_t{28268862493451361LL},
    int64_t{11595587761237858LL},
    int64_t{32695216228083744LL},
    int64_t{9117568898706787LL},
    int64_t{28197394158285409LL},
    int64_t{13546161100320869LL},
    int64_t{30997691473862697LL},
    int64_t{11593733386564728LL},
    int64_t{33898081971152928LL},
    int64_t{11586023942004852LL},
    int64_t{31075975797155872LL},
    int64_t{17214093201582112LL},
    int64_t{30449202658549821LL},
    int64_t{31069394530754927LL},
    int64_t{14109111321846372LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{32195248316703347LL},
    int64_t{9054650592552295LL},
    int64_t{9132992188915762LL},
    int64_t{12710492769887272LL},
    int64_t{9052494523889440LL},
    int64_t{11585731040389432LL},
    int64_t{9416653303980073LL},
    int64_t{27910142552272672LL},
    int64_t{32776588196867169LL},
    int64_t{30506360054772575LL},
    int64_t{15819911316336492LL},
    int64_t{32211464985585961LL},
    int64_t{31639718943680367LL},
    int64_t{33898082876093229LL},
    int64_t{14487320499595636LL},
    int64_t{17501150830471200LL},
    int64_t{13634391405393008LL},
    int64_t{14698482433531945LL},
    int64_t{15819911681030196LL},
    int64_t{9052485930202656LL},
    int64_t{31279050473698088LL},
    int64_t{14696524061635701LL},
    int64_t{11294648932122157LL},
    int64_t{9060458596168303LL},
    int64_t{9052456015702322LL},
    int64_t{31287841266345000LL},
    int64_t{33258165913526387LL},
    int64_t{14696524431584353LL},
    int64_t{13903824384455456LL},
    int64_t{9052494519416882LL},
    int64_t{11294377387257199LL},
    int64_t{15315364513341814LL},
    int64_t{9052723549642804LL},
    int64_t{11294662046263602LL},
    int64_t{12785539801948205LL},
    int64_t{33054756380764478LL},
    int64_t{9052456166107508LL},
    int64_t{27412390016545832LL},
    int64_t{26868156335156332LL},
    int64_t{27423367785361783LL},
    int64_t{15819092153032547LL},
    int64_t{32193027785973556LL},
    int64_t{9054650592556897LL},
    int64_t{9052511983924079LL},
    int64_t{13827928246725416LL},
    int64_t{15331745429727542LL},
    int64_t{9052520293691168LL},
    int64_t{11585730806116207LL},
    int64_t{41}
  );
}

/// Unpack and parse `xa-air-rt-w1d-hmac384-routines` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac384_routines() {
  return xa_air_rt_w1d_parse7(xa_append_fast(xa_air_rt_w1d_hmac384_routines_0(), xa_air_rt_w1d_hmac384_routines_1()));
}

/// Unexpanded compact keyed HMAC-SHA256, HMAC-SHA384, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_raw() {
  return xa_air_rt_w1d_concat(
    al_list(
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
    )
  );
}

/// Complete keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (eagerly expanded).
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_routines() {
  return xa_air_rt_w1n_expand_list(
    xa_air_rt_w1d_hmac_raw(),
    nullptr,
    xa_air_rt_w1n_stmpl(),
    nullptr
  );
}

/// Lazy keyed HMAC-SHA256, SHA-256 midstate, QUIC 1-RTT, SecretSlot ECB & HKDF routine list (expanded on demand).
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_routines_lazy() {
  return xa_air_rt_w1n_lazy_list(xa_air_rt_w1d_hmac_raw(), al_sym("w2p"), nullptr, nullptr);
}

