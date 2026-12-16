// [Alien pure view (cpp) | 22 fns, 0 structs | 0 effectful]

#include <any>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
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

struct AlPair {
  AlVal head;
  AlVal tail;
  template <typename A, typename B>
  operator std::pair<A, B>() const { return {static_cast<A>(head), static_cast<B>(tail)}; }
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
template <typename T> inline bool al_is_null(const T& x) {
  using D = std::decay_t<T>;
  if constexpr (std::is_same_v<D, std::nullptr_t>) { (void)x; return true; }
  else if constexpr (std::is_same_v<D, bool>) return !x;
  else if constexpr (requires { x.is_null(); }) return x.is_null();
  else if constexpr (requires { x.has_value(); *x; }) return !x.has_value() || al_is_null(*x);
  else if constexpr (requires { x.has_value(); }) return !x.has_value();
  else if constexpr (std::is_pointer_v<std::remove_cv_t<std::remove_reference_t<T>>>) return x == nullptr;
  else { (void)x; return false; }
}
template <typename T> inline bool al_truthy(const T& x) { return !al_is_null(x); }
template <typename F1, typename F2> inline auto al_if(bool c, F1&& a, F2&& b) {
  using R1 = std::decay_t<std::invoke_result_t<F1>>;
  using R2 = std::decay_t<std::invoke_result_t<F2>>;
  if constexpr (std::is_same_v<R1, R2>) {
    return c ? a() : b();
  } else if constexpr ((std::is_same_v<R1, std::string> && !std::is_same_v<R2, std::nullptr_t> && std::is_convertible_v<R2, std::string_view>) ||
                       (std::is_same_v<R2, std::string> && !std::is_same_v<R1, std::nullptr_t> && std::is_convertible_v<R1, std::string_view>)) {
    return c ? std::string(a()) : std::string(b());
  } else if constexpr (std::is_integral_v<R1> && !std::is_same_v<R1, bool> &&
                       std::is_integral_v<R2> && !std::is_same_v<R2, bool>) {
    return c ? static_cast<int64_t>(a()) : static_cast<int64_t>(b());
  } else {
    return c ? AlVal(a()) : AlVal(b());
  }
}
inline int64_t al_fx_wrap(uint64_t u) { return static_cast<int64_t>(u << 3) >> 3; }
template <typename A, typename B> inline auto al_shr(const A& a, const B& b) {
  using DA = std::decay_t<A>; using DB = std::decay_t<B>;
  if constexpr (std::is_integral_v<DA> && !std::is_same_v<DA, bool> && std::is_integral_v<DB> && !std::is_same_v<DB, bool>) {
    return al_fx_wrap(static_cast<uint64_t>(static_cast<int64_t>(a))) >> (static_cast<uint64_t>(static_cast<int64_t>(b)) & 63ULL);
  } else { (void)a; (void)b; return AlVal{}; }
}
template <typename H, typename T> inline auto al_cons(H&& h, const T& t) {
  using DT = std::decay_t<T>;
  if constexpr (requires { t.begin(); t.end(); t.size(); typename DT::value_type; requires !std::is_same_v<DT, std::string>; }) {
    using E = typename DT::value_type;
    if constexpr (std::is_constructible_v<E, H>) {
      DT r; r.reserve(t.size() + 1); r.push_back(E(std::forward<H>(h))); r.insert(r.end(), t.begin(), t.end()); return r;
    } else if constexpr (requires { h.has_value(); *h; requires std::is_constructible_v<E, decltype(*h)>; }) {
      DT r; r.reserve(t.size() + 1); r.push_back(h.has_value() ? E(*h) : E{}); r.insert(r.end(), t.begin(), t.end()); return r;
    } else { return AlPair{AlVal(std::forward<H>(h)), AlVal(t)}; }
  } else { return AlPair{AlVal(std::forward<H>(h)), AlVal(t)}; }
}
template <typename C> inline auto al_head(const C& xs) {
  using D = std::decay_t<C>;
  if constexpr (requires { xs.first; xs.second; }) return xs.first;
  else if constexpr (requires { xs.head; }) return xs.head;
  else if constexpr (requires { xs.front(); xs.empty(); } && !std::is_same_v<D, std::string>) return xs.empty() ? typename D::value_type{} : static_cast<typename D::value_type>(xs.front());
  else { (void)xs; return AlVal{}; }
}
template <typename C> inline auto al_tail(const C& xs) {
  using D = std::decay_t<C>;
  if constexpr (requires { xs.first; xs.second; }) return xs.second;
  else if constexpr (requires { xs.tail; }) return xs.tail;
  else if constexpr (requires { xs.begin(); xs.end(); xs.empty(); } && !std::is_same_v<D, std::string>) {
    if (xs.empty()) return D{};
    auto it = xs.begin(); ++it;
    return D(it, xs.end());
  } else { (void)xs; return AlVal{}; }
}
template <typename T> inline std::string al_str(const T& x) {
  using D = std::decay_t<T>;
  if constexpr (std::is_same_v<D, std::string>) return x;
  else if constexpr (std::is_array_v<std::remove_reference_t<T>> && std::is_same_v<std::remove_cv_t<std::remove_extent_t<std::remove_reference_t<T>>>, char>) return std::string(x);
  else if constexpr (std::is_same_v<D, const char*> || std::is_same_v<D, char*>) return x ? std::string(x) : std::string{};
  else if constexpr (std::is_same_v<D, std::string_view>) return std::string(x);
  else if constexpr (std::is_same_v<D, bool>) return x ? "t" : "nil";
  else if constexpr (std::is_integral_v<D>) return std::to_string(static_cast<int64_t>(x));
  else if constexpr (std::is_floating_point_v<D>) return std::to_string(static_cast<double>(x));
  else if constexpr (requires { x.name; requires std::is_same_v<std::decay_t<decltype(x.name)>, std::string>; }) return x.name;
  else if constexpr (std::is_same_v<D, AlVal>) return x.is_int() ? std::to_string(x.iv) : (x.is_f64() ? std::to_string(x.fv) : (x.kind == AlVal::Kind::Bool ? std::string("t") : (x.is_null() ? std::string("nil") : x.sv)));
  else if constexpr (requires { x.has_value(); *x; }) return x.has_value() ? al_str(*x) : std::string("nil");
  else { (void)x; return {}; }
}
template <typename C> inline auto al_reverse(const C& xs) {
  using D = std::decay_t<C>;
  if constexpr (requires { xs.rbegin(); xs.rend(); } && !std::is_same_v<D, std::string>) return D(xs.rbegin(), xs.rend());
  else return AlVal(xs);
}
template <typename C> inline std::string al_bytes_concat(const C& xs) {
  if constexpr (requires { xs.begin(); xs.end(); } && !std::is_same_v<std::decay_t<C>, std::string>) {
    std::string out; for (const auto& s : xs) out += al_str(s); return out;
  } else { (void)xs; return {}; }
}
inline std::string al_bytes_byte(int64_t b) { return std::string(1, static_cast<char>(b & 255)); }

/// Serialize a list of unsigned 32-bit integers into little-endian bytes for static .rodata.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha1_u32_bytes(auto ws, auto acc) {
  if (al_is_null(ws)) {
    return al_reverse(acc);
  } else {
    const auto w = al_head(ws);
    return xa_air_rt_w1d_sha1_u32_bytes(
      al_tail(ws),
      al_cons((al_shr(w, int64_t{24}) & int64_t{255}), al_cons((al_shr(w, int64_t{16}) & int64_t{255}), al_cons((al_shr(w, int64_t{8}) & int64_t{255}), al_cons((w & int64_t{255}), acc))))
    );
  }
}

/// Static FIPS 180-4 Section 5.3.1 SHA-1 initial hash values H0..H4 in native little-endian u32 order.
[[nodiscard]] AlVal xa_air_rt_w1d_sha1_data() {
  return al_list(
    al_list(
      al_sym("data"),
      "rt_d_sha1_iv",
      "raw",
      xa_air_rt_w1d_sha1_u32_bytes(
        sexp(
          int64_t{1732584193},
          int64_t{4023233417LL},
          int64_t{2562383102LL},
          int64_t{271733878},
          int64_t{3285377520LL}
        ),
        nullptr
      )
    )
  );
}

/// Compact constant-time 80-round FIPS 180-4 SHA-1 multi-block SW fallback compressor `rt_w1d_sha1_compress`.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha1_compress_routine() {
  return sexp(al_sym("routine"), "rt_w1d_sha1_compress", sexp(
    sexp(al_sym("st"), al_sym("ptr")),
    sexp(al_sym("$x7"), al_sym("blk"), al_sym("nblks")),
    sexp(al_sym("wp"), al_sym("ptr"))
  ), al_sym("->"), nullptr, sexp(al_sym("attrs"), al_sym("noguard")), sexp(
    al_sym("let"),
    sexp(
      sexp(al_sym("bp"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("blk"))),
      sexp(al_sym("rem"), al_sym("i64"), al_sym("nblks"))
    ),
    sexp(
      al_sym("while"),
      sexp(al_sym(">"), al_sym("rem"), int64_t{0}),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("a"),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{0})
          ),
          al_sym("b"),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{4})
          ),
          al_sym("c"),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{8})
          ),
          al_sym("d"),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{12})
          ),
          al_sym("e"),
          sexp(
            al_sym("zext"),
            al_sym("i64"),
            sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{16})
          ),
          al_sym("rnd"),
          int64_t{0}
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("rnd"), int64_t{80}),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("s"),
              sexp(al_sym("and"), al_sym("rnd"), int64_t{15}),
              al_sym("s4"),
              sexp(al_sym("shl"), al_sym("s"), int64_t{2}),
              al_sym("w"),
              sexp(
                al_sym("if"),
                sexp(al_sym("<"), al_sym("rnd"), int64_t{16}),
                sexp(
                  al_sym("zext"),
                  al_sym("i64"),
                  sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("bp"), al_sym("s4")))
                ),
                sexp(
                  al_sym("rotr32"),
                  sexp(
                    al_sym("xor"),
                    sexp(
                      al_sym("xor"),
                      sexp(
                        al_sym("zext"),
                        al_sym("i64"),
                        sexp(
                          al_sym("load"),
                          al_sym("i32"),
                          al_sym("wp"),
                          sexp(
                            al_sym("shl"),
                            sexp(al_sym("and"), sexp(al_sym("+"), al_sym("s"), int64_t{13}), int64_t{15}),
                            int64_t{2}
                          )
                        )
                      ),
                      sexp(
                        al_sym("zext"),
                        al_sym("i64"),
                        sexp(
                          al_sym("load"),
                          al_sym("i32"),
                          al_sym("wp"),
                          sexp(
                            al_sym("shl"),
                            sexp(al_sym("and"), sexp(al_sym("+"), al_sym("s"), int64_t{8}), int64_t{15}),
                            int64_t{2}
                          )
                        )
                      )
                    ),
                    sexp(
                      al_sym("xor"),
                      sexp(
                        al_sym("zext"),
                        al_sym("i64"),
                        sexp(
                          al_sym("load"),
                          al_sym("i32"),
                          al_sym("wp"),
                          sexp(
                            al_sym("shl"),
                            sexp(al_sym("and"), sexp(al_sym("+"), al_sym("s"), int64_t{2}), int64_t{15}),
                            int64_t{2}
                          )
                        )
                      ),
                      sexp(
                        al_sym("zext"),
                        al_sym("i64"),
                        sexp(al_sym("load"), al_sym("i32"), al_sym("wp"), al_sym("s4"))
                      )
                    )
                  ),
                  int64_t{31}
                )
              ),
              al_sym("f"),
              sexp(
                al_sym("if"),
                sexp(al_sym("<"), al_sym("rnd"), int64_t{20}),
                sexp(
                  al_sym("xor"),
                  al_sym("d"),
                  sexp(al_sym("and"), al_sym("b"), sexp(al_sym("xor"), al_sym("c"), al_sym("d")))
                ),
                sexp(
                  al_sym("if"),
                  sexp(al_sym("<"), al_sym("rnd"), int64_t{40}),
                  sexp(al_sym("xor"), al_sym("b"), sexp(al_sym("xor"), al_sym("c"), al_sym("d"))),
                  sexp(
                    al_sym("if"),
                    sexp(al_sym("<"), al_sym("rnd"), int64_t{60}),
                    sexp(
                      al_sym("or"),
                      sexp(al_sym("and"), al_sym("b"), al_sym("c")),
                      sexp(al_sym("and"), al_sym("d"), sexp(al_sym("or"), al_sym("b"), al_sym("c")))
                    ),
                    sexp(al_sym("xor"), al_sym("b"), sexp(al_sym("xor"), al_sym("c"), al_sym("d")))
                  )
                )
              ),
              al_sym("k"),
              sexp(
                al_sym("if"),
                sexp(al_sym("<"), al_sym("rnd"), int64_t{20}),
                int64_t{1518500249},
                sexp(
                  al_sym("if"),
                  sexp(al_sym("<"), al_sym("rnd"), int64_t{40}),
                  int64_t{1859775393},
                  sexp(
                    al_sym("if"),
                    sexp(al_sym("<"), al_sym("rnd"), int64_t{60}),
                    int64_t{-1894007588},
                    int64_t{-899497514}
                  )
                )
              ),
              al_sym("t0"),
              sexp(
                al_sym("+"),
                sexp(
                  al_sym("+"),
                  sexp(al_sym("+"), al_sym("e"), sexp(al_sym("rotr32"), al_sym("a"), int64_t{27})),
                  sexp(al_sym("+"), al_sym("f"), al_sym("k"))
                ),
                al_sym("w")
              )
            ),
            sexp(
              al_sym("store"),
              al_sym("i32"),
              al_sym("wp"),
              al_sym("s4"),
              sexp(al_sym("trunc"), al_sym("i32"), al_sym("w"))
            ),
            sexp(
              al_sym("$x10"),
              al_sym("e"),
              al_sym("d"),
              al_sym("d"),
              al_sym("c"),
              al_sym("c"),
              sexp(al_sym("rotr32"), al_sym("b"), int64_t{2}),
              al_sym("b"),
              al_sym("a"),
              al_sym("a"),
              al_sym("t0")
            ),
            sexp(al_sym("$x23"), al_sym("rnd"), int64_t{1})
          )
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("st"),
          int64_t{0},
          sexp(
            al_sym("trunc"),
            al_sym("i32"),
            sexp(
              al_sym("+"),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{0})
              ),
              al_sym("a")
            )
          )
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("st"),
          int64_t{4},
          sexp(
            al_sym("trunc"),
            al_sym("i32"),
            sexp(
              al_sym("+"),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{4})
              ),
              al_sym("b")
            )
          )
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("st"),
          int64_t{8},
          sexp(
            al_sym("trunc"),
            al_sym("i32"),
            sexp(
              al_sym("+"),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{8})
              ),
              al_sym("c")
            )
          )
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("st"),
          int64_t{12},
          sexp(
            al_sym("trunc"),
            al_sym("i32"),
            sexp(
              al_sym("+"),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{12})
              ),
              al_sym("d")
            )
          )
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("st"),
          int64_t{16},
          sexp(
            al_sym("trunc"),
            al_sym("i32"),
            sexp(
              al_sym("+"),
              sexp(
                al_sym("zext"),
                al_sym("i64"),
                sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{16})
              ),
              al_sym("e")
            )
          )
        ),
        sexp(al_sym("set!"), al_sym("bp"), sexp(al_sym("ptr+"), al_sym("bp"), int64_t{64})),
        sexp(al_sym("$x24"), al_sym("rem"), int64_t{1})
      )
    )
  ));
}

/// SHA-1 block-zero helper, HW leaf stub, raw driver and `bytes-sha1` builtin entrypoint.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha1_hash_routines() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_sha1_blocks_shani",
      sexp(
        sexp(al_sym("st"), al_sym("ptr")),
        sexp(al_sym("$x7"), al_sym("blk"), al_sym("nblks"))
      ),
      al_sym("->"),
      nullptr,
      sexp(
        al_sym("attrs"),
        al_sym("noguard"),
        al_sym("no-tc"),
        al_sym("noinline"),
        al_sym("hw-sha1")
      ),
      sexp(al_sym("ret"))
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sha1_zero64",
      sexp(sexp(al_sym("p"), al_sym("ptr"))),
      al_sym("->"),
      nullptr,
      sexp(al_sym("attrs"), al_sym("noguard")),
      sexp(
        al_sym("$x3"),
        al_sym("p"),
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
        int64_t{0},
        int64_t{56},
        int64_t{0}
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_sha1_raw",
      sexp(sexp(al_sym("$x7"), al_sym("mp"), al_sym("mlen"), al_sym("op"))),
      al_sym("->"),
      nullptr,
      sexp(al_sym("attrs"), al_sym("noguard")),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(
            al_sym("iv"),
            al_sym("ptr"),
            sexp(al_sym("i64->ptr"), sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_sha1_iv")))
          ),
          sexp(al_sym("shani"), al_sym("i64"), sexp(al_sym("call"), "rt_w1d_sha256_hw_flag")),
          sexp(al_sym("scr"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{224})),
          sexp(al_sym("st"), al_sym("ptr"), al_sym("scr")),
          sexp(al_sym("wp"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("scr"), int64_t{24})),
          sexp(al_sym("blk"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("scr"), int64_t{88})),
          sexp(
            al_sym("$x2"),
            al_sym("nfull"),
            sexp(al_sym("shr"), al_sym("mlen"), int64_t{6}),
            al_sym("rem"),
            sexp(al_sym("and"), al_sym("mlen"), int64_t{63})
          )
        ),
        sexp(
          al_sym("$x3"),
          al_sym("st"),
          int64_t{0},
          sexp(al_sym("load"), al_sym("i64"), al_sym("iv"), int64_t{0}),
          int64_t{8},
          sexp(al_sym("load"), al_sym("i64"), al_sym("iv"), int64_t{8})
        ),
        sexp(
          al_sym("store"),
          al_sym("i32"),
          al_sym("st"),
          int64_t{16},
          sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{16})
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym(">"), al_sym("nfull"), int64_t{0}),
          sexp(
            al_sym("if"),
            sexp(al_sym("=="), al_sym("shani"), int64_t{1}),
            sexp(
              al_sym("call-void"),
              "rt_sha1_blocks_shani",
              al_sym("st"),
              al_sym("mp"),
              al_sym("nfull")
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sha1_compress",
              al_sym("st"),
              al_sym("mp"),
              al_sym("nfull"),
              al_sym("wp")
            )
          )
        ),
        sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("blk")),
        sexp(
          al_sym("if"),
          sexp(al_sym(">="), al_sym("rem"), int64_t{56}),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sha1_zero64",
            sexp(al_sym("ptr+"), al_sym("blk"), int64_t{64})
          )
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym(">"), al_sym("rem"), int64_t{0}),
          sexp(
            al_sym("memcpy"),
            al_sym("blk"),
            sexp(
              al_sym("i64->ptr"),
              sexp(al_sym("+"), al_sym("mp"), sexp(al_sym("shl"), al_sym("nfull"), int64_t{6}))
            ),
            al_sym("rem")
          )
        ),
        sexp(al_sym("$x4"), al_sym("blk"), al_sym("rem"), int64_t{128}),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("nb"),
            sexp(
              al_sym("if"),
              sexp(al_sym(">="), al_sym("rem"), int64_t{56}),
              int64_t{2},
              int64_t{1}
            )
          ),
          sexp(
            al_sym("store"),
            al_sym("i64"),
            al_sym("blk"),
            sexp(al_sym("-"), sexp(al_sym("shl"), al_sym("nb"), int64_t{6}), int64_t{8}),
            sexp(al_sym("bswap64"), sexp(al_sym("shl"), al_sym("mlen"), int64_t{3}))
          ),
          sexp(
            al_sym("if"),
            sexp(al_sym("=="), al_sym("shani"), int64_t{1}),
            sexp(
              al_sym("call-void"),
              "rt_sha1_blocks_shani",
              al_sym("st"),
              sexp(al_sym("ptr->i64"), al_sym("blk")),
              al_sym("nb")
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sha1_compress",
              al_sym("st"),
              sexp(al_sym("ptr->i64"), al_sym("blk")),
              al_sym("nb"),
              al_sym("wp")
            )
          )
        ),
        sexp(
          al_sym("let"),
          sexp(sexp(al_sym("o"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("op")))),
          sexp(
            al_sym("store"),
            al_sym("i32"),
            al_sym("o"),
            int64_t{0},
            sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{0}))
          ),
          sexp(
            al_sym("store"),
            al_sym("i32"),
            al_sym("o"),
            int64_t{4},
            sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{4}))
          ),
          sexp(
            al_sym("store"),
            al_sym("i32"),
            al_sym("o"),
            int64_t{8},
            sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{8}))
          ),
          sexp(
            al_sym("store"),
            al_sym("i32"),
            al_sym("o"),
            int64_t{12},
            sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{12}))
          ),
          sexp(
            al_sym("store"),
            al_sym("i32"),
            al_sym("o"),
            int64_t{16},
            sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{16}))
          )
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("shani"), int64_t{1}),
          sexp(
            al_sym("progn"),
            sexp(
              al_sym("$x3"),
              al_sym("st"),
              int64_t{0},
              int64_t{0},
              int64_t{8},
              int64_t{0},
              int64_t{16},
              int64_t{0}
            ),
            sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("blk")),
            sexp(
              al_sym("if"),
              sexp(al_sym(">="), al_sym("rem"), int64_t{56}),
              sexp(
                al_sym("call-void"),
                "rt_w1d_sha1_zero64",
                sexp(al_sym("ptr+"), al_sym("blk"), int64_t{64})
              )
            )
          ),
          sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("scr"), int64_t{224})
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_sha1",
      sexp(sexp(al_sym("data"), al_sym("val"))),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("wd"), sexp(al_sym("val->i64"), al_sym("data"))),
        sexp(
          al_sym("$x11"),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wd"), int64_t{7}), int64_t{2}),
          sexp(al_sym("call-void"), "rt_err_not_str"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sb_charge",
            sexp(
              al_sym("+"),
              int64_t{1},
              sexp(
                al_sym("shr"),
                sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wd"), int64_t{2}), int64_t{8}),
                int64_t{6}
              )
            )
          )
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{20})),
            sexp(
              al_sym("$x2"),
              al_sym("od"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("data")), int64_t{2}),
              al_sym("oo"),
              sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2})
            )
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sha1_raw",
            sexp(al_sym("+"), al_sym("od"), int64_t{16}),
            sexp(al_sym("$x6"), al_sym("od"), int64_t{8}),
            sexp(al_sym("+"), al_sym("oo"), int64_t{16})
          ),
          sexp(al_sym("ret"), al_sym("out"))
        )
      )
    )
  );
}

/// RFC 2104 HMAC-SHA1 raw driver and `bytes-hmac-sha1` builtin entrypoint.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_hmac_sha1_routines() {
  return sexp(sexp(al_sym("routine"), "rt_w1d_hmac_sha1_raw", sexp(
    sexp(
      al_sym("$x7"),
      al_sym("kp"),
      al_sym("klen"),
      al_sym("mp"),
      al_sym("mlen"),
      al_sym("op")
    )
  ), al_sym("->"), nullptr, sexp(al_sym("attrs"), al_sym("noguard")), sexp(
    al_sym("let*"),
    sexp(
      sexp(
        al_sym("iv"),
        al_sym("ptr"),
        sexp(al_sym("i64->ptr"), sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_sha1_iv")))
      ),
      sexp(
        al_sym("hcp"),
        al_sym("ptr"),
        sexp(
          al_sym("i64->ptr"),
          sexp(al_sym("val->i64"), sexp(al_sym("data"), "rt_d_hmac_consts"))
        )
      ),
      sexp(
        al_sym("$x2"),
        al_sym("shani"),
        sexp(al_sym("call"), "rt_w1d_sha256_hw_flag"),
        al_sym("ip_c"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("hcp"), int64_t{0}),
        al_sym("op_c"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("hcp"), int64_t{16})
      ),
      sexp(al_sym("scr"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{408})),
      sexp(al_sym("st"), al_sym("ptr"), al_sym("scr")),
      sexp(al_sym("wp"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("scr"), int64_t{24})),
      sexp(al_sym("ipad"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("scr"), int64_t{88})),
      sexp(al_sym("blk"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("scr"), int64_t{152})),
      sexp(al_sym("opad"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("scr"), int64_t{280})),
      sexp(al_sym("oblk"), al_sym("ptr"), sexp(al_sym("ptr+"), al_sym("scr"), int64_t{344})),
      sexp(
        al_sym("$x2"),
        al_sym("nfull"),
        sexp(al_sym("shr"), al_sym("mlen"), int64_t{6}),
        al_sym("rem"),
        sexp(al_sym("and"), al_sym("mlen"), int64_t{63}),
        al_sym("j"),
        int64_t{0}
      )
    ),
    sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("ipad")),
    sexp(
      al_sym("if"),
      sexp(al_sym(">"), al_sym("klen"), int64_t{64}),
      sexp(
        al_sym("call-void"),
        "rt_w1d_sha1_raw",
        al_sym("kp"),
        al_sym("klen"),
        sexp(al_sym("ptr->i64"), al_sym("ipad"))
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym(">"), al_sym("klen"), int64_t{0}),
        sexp(
          al_sym("memcpy"),
          al_sym("ipad"),
          sexp(al_sym("i64->ptr"), al_sym("kp")),
          al_sym("klen")
        )
      )
    ),
    sexp(
      al_sym("while"),
      sexp(al_sym("<"), al_sym("j"), int64_t{64}),
      sexp(
        al_sym("$x9"),
        sexp(al_sym("kw"), sexp(al_sym("load"), al_sym("i64"), al_sym("ipad"), al_sym("j"))),
        sexp(
          al_sym("store"),
          al_sym("i64"),
          al_sym("opad"),
          al_sym("j"),
          sexp(al_sym("xor"), al_sym("kw"), al_sym("op_c"))
        ),
        sexp(
          al_sym("store"),
          al_sym("i64"),
          al_sym("ipad"),
          al_sym("j"),
          sexp(al_sym("xor"), al_sym("kw"), al_sym("ip_c"))
        )
      ),
      sexp(al_sym("$x23"), al_sym("j"), int64_t{8})
    ),
    sexp(
      al_sym("$x3"),
      al_sym("st"),
      int64_t{0},
      sexp(al_sym("load"), al_sym("i64"), al_sym("iv"), int64_t{0}),
      int64_t{8},
      sexp(al_sym("load"), al_sym("i64"), al_sym("iv"), int64_t{8})
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("st"),
      int64_t{16},
      sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{16})
    ),
    sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("blk")),
    sexp(
      al_sym("if"),
      sexp(al_sym(">="), al_sym("rem"), int64_t{56}),
      sexp(
        al_sym("call-void"),
        "rt_w1d_sha1_zero64",
        sexp(al_sym("ptr+"), al_sym("blk"), int64_t{64})
      )
    ),
    sexp(
      al_sym("if"),
      sexp(al_sym(">"), al_sym("rem"), int64_t{0}),
      sexp(
        al_sym("memcpy"),
        al_sym("blk"),
        sexp(
          al_sym("i64->ptr"),
          sexp(al_sym("+"), al_sym("mp"), sexp(al_sym("shl"), al_sym("nfull"), int64_t{6}))
        ),
        al_sym("rem")
      )
    ),
    sexp(al_sym("$x4"), al_sym("blk"), al_sym("rem"), int64_t{128}),
    sexp(
      al_sym("$x9"),
      sexp(
        al_sym("nb"),
        sexp(
          al_sym("if"),
          sexp(al_sym(">="), al_sym("rem"), int64_t{56}),
          int64_t{2},
          int64_t{1}
        )
      ),
      sexp(
        al_sym("store"),
        al_sym("i64"),
        al_sym("blk"),
        sexp(al_sym("-"), sexp(al_sym("shl"), al_sym("nb"), int64_t{6}), int64_t{8}),
        sexp(
          al_sym("bswap64"),
          sexp(al_sym("shl"), sexp(al_sym("+"), al_sym("mlen"), int64_t{64}), int64_t{3})
        )
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), al_sym("shani"), int64_t{1}),
        sexp(
          al_sym("$x13"),
          al_sym("nfull"),
          sexp(
            al_sym("call-void"),
            "rt_sha1_blocks_shani",
            al_sym("st"),
            sexp(al_sym("ptr->i64"), al_sym("ipad")),
            sexp(al_sym("+"), al_sym("nb"), int64_t{1})
          ),
          sexp(
            al_sym("progn"),
            sexp(
              al_sym("call-void"),
              "rt_sha1_blocks_shani",
              al_sym("st"),
              sexp(al_sym("ptr->i64"), al_sym("ipad")),
              int64_t{1}
            ),
            sexp(
              al_sym("call-void"),
              "rt_sha1_blocks_shani",
              al_sym("st"),
              al_sym("mp"),
              al_sym("nfull")
            ),
            sexp(
              al_sym("call-void"),
              "rt_sha1_blocks_shani",
              al_sym("st"),
              sexp(al_sym("ptr->i64"), al_sym("blk")),
              al_sym("nb")
            )
          )
        ),
        sexp(
          al_sym("progn"),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sha1_compress",
            al_sym("st"),
            sexp(al_sym("ptr->i64"), al_sym("ipad")),
            int64_t{1},
            al_sym("wp")
          ),
          sexp(
            al_sym("if"),
            sexp(al_sym(">"), al_sym("nfull"), int64_t{0}),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sha1_compress",
              al_sym("st"),
              al_sym("mp"),
              al_sym("nfull"),
              al_sym("wp")
            )
          ),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sha1_compress",
            al_sym("st"),
            sexp(al_sym("ptr->i64"), al_sym("blk")),
            al_sym("nb"),
            al_sym("wp")
          )
        )
      )
    ),
    sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("oblk")),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("oblk"),
      int64_t{0},
      sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{0}))
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("oblk"),
      int64_t{4},
      sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{4}))
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("oblk"),
      int64_t{8},
      sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{8}))
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("oblk"),
      int64_t{12},
      sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{12}))
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("oblk"),
      int64_t{16},
      sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{16}))
    ),
    sexp(al_sym("$x4"), al_sym("oblk"), int64_t{20}, int64_t{128}),
    sexp(
      al_sym("store"),
      al_sym("i64"),
      al_sym("oblk"),
      int64_t{56},
      sexp(al_sym("bswap64"), int64_t{672})
    ),
    sexp(
      al_sym("$x3"),
      al_sym("st"),
      int64_t{0},
      sexp(al_sym("load"), al_sym("i64"), al_sym("iv"), int64_t{0}),
      int64_t{8},
      sexp(al_sym("load"), al_sym("i64"), al_sym("iv"), int64_t{8})
    ),
    sexp(
      al_sym("store"),
      al_sym("i32"),
      al_sym("st"),
      int64_t{16},
      sexp(al_sym("load"), al_sym("i32"), al_sym("iv"), int64_t{16})
    ),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), al_sym("shani"), int64_t{1}),
      sexp(
        al_sym("call-void"),
        "rt_sha1_blocks_shani",
        al_sym("st"),
        sexp(al_sym("ptr->i64"), al_sym("opad")),
        int64_t{2}
      ),
      sexp(
        al_sym("call-void"),
        "rt_w1d_sha1_compress",
        al_sym("st"),
        sexp(al_sym("ptr->i64"), al_sym("opad")),
        int64_t{2},
        al_sym("wp")
      )
    ),
    sexp(
      al_sym("let"),
      sexp(sexp(al_sym("o"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("op")))),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("o"),
        int64_t{0},
        sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{0}))
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("o"),
        int64_t{4},
        sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{4}))
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("o"),
        int64_t{8},
        sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{8}))
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("o"),
        int64_t{12},
        sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{12}))
      ),
      sexp(
        al_sym("store"),
        al_sym("i32"),
        al_sym("o"),
        int64_t{16},
        sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("st"), int64_t{16}))
      )
    ),
    sexp(
      al_sym("if"),
      sexp(al_sym("=="), al_sym("shani"), int64_t{1}),
      sexp(
        al_sym("progn"),
        sexp(
          al_sym("$x3"),
          al_sym("st"),
          int64_t{0},
          int64_t{0},
          int64_t{8},
          int64_t{0},
          int64_t{16},
          int64_t{0}
        ),
        sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("ipad")),
        sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("blk")),
        sexp(
          al_sym("if"),
          sexp(al_sym(">="), al_sym("rem"), int64_t{56}),
          sexp(
            al_sym("call-void"),
            "rt_w1d_sha1_zero64",
            sexp(al_sym("ptr+"), al_sym("blk"), int64_t{64})
          )
        ),
        sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("opad")),
        sexp(al_sym("call-void"), "rt_w1d_sha1_zero64", al_sym("oblk"))
      ),
      sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("scr"), int64_t{408})
    )
  )), sexp(
    al_sym("routine"),
    "rt_b_bytes_hmac_sha1",
    sexp(sexp(al_sym("key"), al_sym("val")), sexp(al_sym("msg"), al_sym("val"))),
    al_sym("->"),
    sexp(al_sym("val")),
    sexp(
      al_sym("$x9"),
      sexp(
        al_sym("wk"),
        sexp(al_sym("val->i64"), al_sym("key")),
        al_sym("wm"),
        sexp(al_sym("val->i64"), al_sym("msg"))
      ),
      sexp(
        al_sym("$x11"),
        sexp(
          al_sym("or"),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wk"), int64_t{7}), int64_t{2}),
          sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wm"), int64_t{7}), int64_t{2})
        ),
        sexp(al_sym("call-void"), "rt_err_not_str"),
        sexp(al_sym("ret"), sexp(nullptr))
      ),
      sexp(
        al_sym("if"),
        sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
        sexp(
          al_sym("$x8"),
          sexp(
            al_sym("klen0"),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wk"), int64_t{2}), int64_t{8}),
            al_sym("mlen0"),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wm"), int64_t{2}), int64_t{8}),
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
            sexp(
              al_sym("+"),
              int64_t{2},
              sexp(al_sym("shr"), sexp(al_sym("+"), al_sym("kcost"), al_sym("mlen0")), int64_t{6})
            )
          )
        )
      ),
      sexp(
        al_sym("let*"),
        sexp(
          sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{20})),
          sexp(
            al_sym("$x2"),
            al_sym("ok"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("key")), int64_t{2}),
            al_sym("om"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("msg")), int64_t{2}),
            al_sym("oo"),
            sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2})
          )
        ),
        sexp(
          al_sym("call-void"),
          "rt_w1d_hmac_sha1_raw",
          sexp(al_sym("+"), al_sym("ok"), int64_t{16}),
          sexp(al_sym("$x6"), al_sym("ok"), int64_t{8}),
          sexp(al_sym("+"), al_sym("om"), int64_t{16}),
          sexp(al_sym("$x6"), al_sym("om"), int64_t{8}),
          sexp(al_sym("+"), al_sym("oo"), int64_t{16})
        ),
        sexp(al_sym("ret"), al_sym("out"))
      )
    )
  ));
}

/// Generated routine `rt_w1d_aes_dec_planes(rkp, nr, pl)`: constant-time 4-block bitsliced AES decryption in place.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_aes_dec_planes_routine() {
  return al_list(al_sym("routine"), "rt_w1d_aes_dec_planes", sexp(
    sexp(al_sym("rkp"), al_sym("ptr")),
    sexp(al_sym("nr"), al_sym("i64")),
    sexp(al_sym("pl"), al_sym("ptr"))
  ), al_sym("->"), nullptr, sexp(al_sym("attrs"), al_sym("noguard")), al_list(al_sym("let*"), sexp(
    sexp(al_sym("top"), al_sym("i64"), sexp(al_sym("shl"), al_sym("nr"), int64_t{6})),
    sexp(al_sym("r"), al_sym("i64"), sexp(al_sym("-"), al_sym("nr"), int64_t{1}))
  ), sexp(
    al_sym("$x9"),
    sexp(al_sym("j"), int64_t{0}),
    sexp(
      al_sym("while"),
      sexp(al_sym("<"), al_sym("j"), int64_t{64}),
      sexp(
        al_sym("store"),
        al_sym("i64"),
        al_sym("pl"),
        al_sym("j"),
        sexp(
          al_sym("xor"),
          sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), al_sym("j")),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("top"), al_sym("j"))
          )
        )
      ),
      sexp(al_sym("$x23"), al_sym("j"), int64_t{8})
    )
  ), al_list(al_sym("while"), sexp(al_sym(">="), al_sym("r"), int64_t{0}), al_list(al_sym("let*"), al_list(
    sexp(al_sym("ro"), al_sym("i64"), sexp(al_sym("shl"), al_sym("r"), int64_t{6})),
    al_list(
      al_sym("q0"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{0}),
        int64_t{0}
      )
    ),
    al_list(
      al_sym("q1"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{8}),
        int64_t{0}
      )
    ),
    al_list(
      al_sym("q2"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{16}),
        int64_t{0}
      )
    ),
    al_list(
      al_sym("q3"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{24}),
        int64_t{0}
      )
    ),
    al_list(
      al_sym("q4"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{32}),
        int64_t{0}
      )
    ),
    al_list(
      al_sym("q5"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{40}),
        int64_t{0}
      )
    ),
    al_list(
      al_sym("q6"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{48}),
        int64_t{0}
      )
    ),
    al_list(
      al_sym("q7"),
      al_sym("i64"),
      xa_air_rt_w1d_aes_rot_call(
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{56}),
        int64_t{0}
      )
    )
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{0},
    sexp(
      al_sym("xor"),
      sexp(al_sym("xor"), al_sym("q7"), al_sym("q5")),
      sexp(al_sym("xor"), al_sym("q2"), int64_t{-1})
    )
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{8},
    sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("q0"), al_sym("q6")), al_sym("q3"))
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{16},
    sexp(
      al_sym("xor"),
      sexp(al_sym("xor"), al_sym("q1"), al_sym("q7")),
      sexp(al_sym("xor"), al_sym("q4"), int64_t{-1})
    )
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{24},
    sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("q2"), al_sym("q0")), al_sym("q5"))
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{32},
    sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("q3"), al_sym("q1")), al_sym("q6"))
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{40},
    sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("q4"), al_sym("q2")), al_sym("q7"))
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{48},
    sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("q5"), al_sym("q3")), al_sym("q0"))
  ), sexp(
    al_sym("store"),
    al_sym("i64"),
    al_sym("pl"),
    int64_t{56},
    sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("q6"), al_sym("q4")), al_sym("q1"))
  ), sexp(al_sym("call-void"), "rt_w1d_aes_bp_sbox_planes", al_sym("pl"), int64_t{-1}), al_list(
    al_sym("let*"),
    sexp(
      sexp(
        al_sym("s0"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{0})
      ),
      sexp(
        al_sym("s1"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{8})
      ),
      sexp(
        al_sym("s2"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{16})
      ),
      sexp(
        al_sym("s3"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{24})
      ),
      sexp(
        al_sym("s4"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{32})
      ),
      sexp(
        al_sym("s5"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{40})
      ),
      sexp(
        al_sym("s6"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{48})
      ),
      sexp(
        al_sym("s7"),
        al_sym("i64"),
        sexp(al_sym("load"), al_sym("i64"), al_sym("pl"), int64_t{56})
      ),
      sexp(
        al_sym("c0"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(
            al_sym("xor"),
            sexp(al_sym("xor"), al_sym("s7"), al_sym("s5")),
            sexp(al_sym("xor"), al_sym("s2"), int64_t{-1})
          ),
          sexp(al_sym("load"), al_sym("i64"), al_sym("rkp"), al_sym("ro"))
        )
      ),
      sexp(
        al_sym("c1"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("s0"), al_sym("s6")), al_sym("s3")),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("ro"), int64_t{8})
          )
        )
      ),
      sexp(
        al_sym("c2"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(
            al_sym("xor"),
            sexp(al_sym("xor"), al_sym("s1"), al_sym("s7")),
            sexp(al_sym("xor"), al_sym("s4"), int64_t{-1})
          ),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("ro"), int64_t{16})
          )
        )
      ),
      sexp(
        al_sym("c3"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("s2"), al_sym("s0")), al_sym("s5")),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("ro"), int64_t{24})
          )
        )
      ),
      sexp(
        al_sym("c4"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("s3"), al_sym("s1")), al_sym("s6")),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("ro"), int64_t{32})
          )
        )
      ),
      sexp(
        al_sym("c5"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("s4"), al_sym("s2")), al_sym("s7")),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("ro"), int64_t{40})
          )
        )
      ),
      sexp(
        al_sym("c6"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("s5"), al_sym("s3")), al_sym("s0")),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("ro"), int64_t{48})
          )
        )
      ),
      sexp(
        al_sym("c7"),
        al_sym("i64"),
        sexp(
          al_sym("xor"),
          sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("s6"), al_sym("s4")), al_sym("s1")),
          sexp(
            al_sym("load"),
            al_sym("i64"),
            al_sym("rkp"),
            sexp(al_sym("+"), al_sym("ro"), int64_t{56})
          )
        )
      )
    ),
    al_list(
      al_sym("if"),
      sexp(al_sym(">"), al_sym("r"), int64_t{0}),
      al_list(
        al_sym("let*"),
        al_list(
          al_list(
            al_sym("d0"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c0"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c0"), int64_t{2})
            )
          ),
          al_list(
            al_sym("d1"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c1"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c1"), int64_t{2})
            )
          ),
          al_list(
            al_sym("d2"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c2"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c2"), int64_t{2})
            )
          ),
          al_list(
            al_sym("d3"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c3"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c3"), int64_t{2})
            )
          ),
          al_list(
            al_sym("d4"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c4"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c4"), int64_t{2})
            )
          ),
          al_list(
            al_sym("d5"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c5"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c5"), int64_t{2})
            )
          ),
          al_list(
            al_sym("d6"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c6"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c6"), int64_t{2})
            )
          ),
          al_list(
            al_sym("d7"),
            al_sym("i64"),
            al_list(
              al_sym("xor"),
              al_sym("c7"),
              xa_air_rt_w1d_aes_rot_call(al_sym("c7"), int64_t{2})
            )
          ),
          sexp(al_sym("b0"), al_sym("i64"), sexp(al_sym("xor"), al_sym("c0"), al_sym("d6"))),
          sexp(
            al_sym("b1"),
            al_sym("i64"),
            sexp(al_sym("xor"), al_sym("c1"), sexp(al_sym("xor"), al_sym("d7"), al_sym("d6")))
          ),
          sexp(
            al_sym("b2"),
            al_sym("i64"),
            sexp(al_sym("xor"), al_sym("c2"), sexp(al_sym("xor"), al_sym("d0"), al_sym("d7")))
          ),
          sexp(
            al_sym("b3"),
            al_sym("i64"),
            sexp(al_sym("xor"), al_sym("c3"), sexp(al_sym("xor"), al_sym("d1"), al_sym("d6")))
          ),
          sexp(
            al_sym("b4"),
            al_sym("i64"),
            sexp(
              al_sym("xor"),
              al_sym("c4"),
              sexp(al_sym("xor"), sexp(al_sym("xor"), al_sym("d2"), al_sym("d7")), al_sym("d6"))
            )
          ),
          sexp(
            al_sym("b5"),
            al_sym("i64"),
            sexp(al_sym("xor"), al_sym("c5"), sexp(al_sym("xor"), al_sym("d3"), al_sym("d7")))
          ),
          sexp(al_sym("b6"), al_sym("i64"), sexp(al_sym("xor"), al_sym("c6"), al_sym("d4"))),
          sexp(al_sym("b7"), al_sym("i64"), sexp(al_sym("xor"), al_sym("c7"), al_sym("d5"))),
          al_list(
            al_sym("v0"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b0"), int64_t{1})
          ),
          al_list(
            al_sym("v1"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b1"), int64_t{1})
          ),
          al_list(
            al_sym("v2"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b2"), int64_t{1})
          ),
          al_list(
            al_sym("v3"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b3"), int64_t{1})
          ),
          al_list(
            al_sym("v4"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b4"), int64_t{1})
          ),
          al_list(
            al_sym("v5"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b5"), int64_t{1})
          ),
          al_list(
            al_sym("v6"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b6"), int64_t{1})
          ),
          al_list(
            al_sym("v7"),
            al_sym("i64"),
            xa_air_rt_w1d_aes_rot_call(al_sym("b7"), int64_t{1})
          ),
          sexp(al_sym("t0"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b0"), al_sym("v0"))),
          sexp(al_sym("t1"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b1"), al_sym("v1"))),
          sexp(al_sym("t2"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b2"), al_sym("v2"))),
          sexp(al_sym("t3"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b3"), al_sym("v3"))),
          sexp(al_sym("t4"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b4"), al_sym("v4"))),
          sexp(al_sym("t5"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b5"), al_sym("v5"))),
          sexp(al_sym("t6"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b6"), al_sym("v6"))),
          sexp(al_sym("t7"), al_sym("i64"), sexp(al_sym("xor"), al_sym("b7"), al_sym("v7")))
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{0},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), al_sym("t7"), al_sym("v0")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t0"), int64_t{2})
          )
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{8},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), sexp(al_sym("xor"), al_sym("t0"), al_sym("t7")), al_sym("v1")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t1"), int64_t{2})
          )
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{16},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), al_sym("t1"), al_sym("v2")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t2"), int64_t{2})
          )
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{24},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), sexp(al_sym("xor"), al_sym("t2"), al_sym("t7")), al_sym("v3")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t3"), int64_t{2})
          )
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{32},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), sexp(al_sym("xor"), al_sym("t3"), al_sym("t7")), al_sym("v4")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t4"), int64_t{2})
          )
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{40},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), al_sym("t4"), al_sym("v5")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t5"), int64_t{2})
          )
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{48},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), al_sym("t5"), al_sym("v6")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t6"), int64_t{2})
          )
        ),
        al_list(
          al_sym("store"),
          al_sym("i64"),
          al_sym("pl"),
          int64_t{56},
          al_list(
            al_sym("xor"),
            al_list(al_sym("xor"), al_sym("t6"), al_sym("v7")),
            xa_air_rt_w1d_aes_rot_call(al_sym("t7"), int64_t{2})
          )
        )
      ),
      sexp(
        al_sym("progn"),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{0}, al_sym("c0")),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{8}, al_sym("c1")),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{16}, al_sym("c2")),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{24}, al_sym("c3")),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{32}, al_sym("c4")),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{40}, al_sym("c5")),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{48}, al_sym("c6")),
        sexp(al_sym("store"), al_sym("i64"), al_sym("pl"), int64_t{56}, al_sym("c7"))
      )
    )
  )), sexp(al_sym("set!"), al_sym("r"), sexp(al_sym("-"), al_sym("r"), int64_t{1})))));
}

/// Portable constant-time bitsliced AES-128/256 inverse block cipher and ECB builtins.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_aes_blk_sw() {
  return al_cons(xa_air_rt_w1d_aes_dec_planes_routine(), sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_aes_dec_sw",
      sexp(
        sexp(al_sym("rk"), al_sym("ptr")),
        sexp(al_sym("$x7"), al_sym("nr"), al_sym("inp"), al_sym("outp"))
      ),
      al_sym("->"),
      nullptr,
      sexp(al_sym("attrs"), al_sym("noguard")),
      sexp(
        al_sym("let"),
        sexp(
          sexp(al_sym("rkp"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{960})),
          sexp(al_sym("pl"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64}))
        ),
        sexp(
          al_sym("call-void"),
          "rt_w1d_aes_pack_rk",
          al_sym("rk"),
          al_sym("nr"),
          al_sym("rkp")
        ),
        sexp(al_sym("call-void"), "rt_w1d_aes_pack1", al_sym("inp"), al_sym("pl"), int64_t{0}),
        sexp(
          al_sym("call-void"),
          "rt_w1d_aes_dec_planes",
          al_sym("rkp"),
          al_sym("nr"),
          al_sym("pl")
        ),
        sexp(
          al_sym("call-void"),
          "rt_w1d_aes_unpack1",
          al_sym("pl"),
          int64_t{0},
          al_sym("outp")
        ),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("pl"), int64_t{64}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rkp"), int64_t{960})
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_aes_ecb_dec_sw_run",
      sexp(sexp(al_sym("$x7"), al_sym("kp"), al_sym("nr"), al_sym("bp"), al_sym("op"))),
      al_sym("->"),
      nullptr,
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")),
      sexp(
        al_sym("let"),
        sexp(sexp(al_sym("rk"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{240}))),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), al_sym("nr"), int64_t{14}),
          sexp(al_sym("call-void"), "rt_w1d_aes256_expand_sw", al_sym("kp"), al_sym("rk")),
          sexp(al_sym("call-void"), "rt_w1d_aes128_expand_sw", al_sym("kp"), al_sym("rk"))
        ),
        sexp(
          al_sym("call-void"),
          "rt_w1d_aes_dec_sw",
          al_sym("rk"),
          al_sym("nr"),
          al_sym("bp"),
          al_sym("op")
        ),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rk"), int64_t{240})
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_aes_ecb_op",
      sexp(
        sexp(al_sym("key"), al_sym("val")),
        sexp(al_sym("blk"), al_sym("val")),
        sexp(al_sym("$x7"), al_sym("klen"), al_sym("isdec"))
      ),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("wk"),
          sexp(al_sym("val->i64"), al_sym("key")),
          al_sym("wb"),
          sexp(al_sym("val->i64"), al_sym("blk"))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wk"), int64_t{7}), int64_t{2}),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wb"), int64_t{7}), int64_t{2})
          ),
          sexp(al_sym("call-void"), "rt_err_not_str"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("!="),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wk"), int64_t{2}), int64_t{8}),
            al_sym("klen")
          ),
          sexp(
            al_sym("$x13"),
            al_sym("isdec"),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("klen"), int64_t{32}),
              sexp(
                al_sym("call-void"),
                "rt_fatal_str",
                sexp(al_sym("data"), "rt_d_aes256_ecb_bad_key")
              ),
              sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_aead_bad_key"))
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("klen"), int64_t{32}),
              sexp(
                al_sym("call-void"),
                "rt_fatal_str",
                sexp(al_sym("data"), "rt_d_aes256_dec_bad_key")
              ),
              sexp(
                al_sym("call-void"),
                "rt_fatal_str",
                sexp(al_sym("data"), "rt_d_aes128_dec_bad_key")
              )
            )
          ),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("!="),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wb"), int64_t{2}), int64_t{8}),
            int64_t{16}
          ),
          sexp(
            al_sym("$x13"),
            al_sym("isdec"),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("klen"), int64_t{32}),
              sexp(
                al_sym("call-void"),
                "rt_fatal_str",
                sexp(al_sym("data"), "rt_d_aes256_ecb_bad_blk")
              ),
              sexp(al_sym("call-void"), "rt_fatal_str", sexp(al_sym("data"), "rt_d_aead_bad_blk"))
            ),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), al_sym("klen"), int64_t{32}),
              sexp(
                al_sym("call-void"),
                "rt_fatal_str",
                sexp(al_sym("data"), "rt_d_aes256_dec_bad_blk")
              ),
              sexp(
                al_sym("call-void"),
                "rt_fatal_str",
                sexp(al_sym("data"), "rt_d_aes128_dec_bad_blk")
              )
            )
          ),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("if"),
          sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
          sexp(al_sym("call-void"), "rt_w1d_sb_charge", int64_t{1})
        ),
        sexp(
          al_sym("let*"),
          sexp(
            sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{16})),
            sexp(
              al_sym("$x2"),
              al_sym("kp"),
              sexp(
                al_sym("+"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("key")), int64_t{2}),
                int64_t{16}
              ),
              al_sym("bp"),
              sexp(
                al_sym("+"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("blk")), int64_t{2}),
                int64_t{16}
              ),
              al_sym("op"),
              sexp(
                al_sym("+"),
                sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2}),
                int64_t{16}
              ),
              al_sym("nr"),
              sexp(
                al_sym("if"),
                sexp(al_sym("=="), al_sym("klen"), int64_t{32}),
                int64_t{14},
                int64_t{10}
              ),
              al_sym("fl"),
              sexp(al_sym("call"), "rt_w1d_aead_hw_flags")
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
                al_sym("kp"),
                int64_t{8},
                al_sym("bp"),
                int64_t{16},
                al_sym("op"),
                int64_t{24},
                al_sym("nr"),
                int64_t{32},
                al_sym("isdec")
              ),
              sexp(al_sym("call"), "rt_aead_aes_ecb_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
            ),
            sexp(
              al_sym("progn"),
              sexp(
                al_sym("$x12"),
                al_sym("isdec"),
                sexp(
                  al_sym("call-void"),
                  "rt_w1d_aes_ecb_dec_sw_run",
                  al_sym("kp"),
                  al_sym("nr"),
                  al_sym("bp"),
                  al_sym("op")
                ),
                sexp(
                  al_sym("call-void"),
                  "rt_w1d_aes_ecb_enc_sw_run",
                  al_sym("kp"),
                  al_sym("nr"),
                  al_sym("bp"),
                  al_sym("op")
                )
              ),
              sexp(al_sym("call-void"), "rt_w1d_aes_scrub_stack")
            )
          ),
          sexp(al_sym("ret"), al_sym("out"))
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_aes256_ecb_block",
      sexp(sexp(al_sym("key"), al_sym("val")), sexp(al_sym("blk"), al_sym("val"))),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_aes_ecb_op",
        al_sym("key"),
        al_sym("blk"),
        int64_t{32},
        int64_t{0}
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_aes128_ecb_decrypt_block",
      sexp(sexp(al_sym("key"), al_sym("val")), sexp(al_sym("blk"), al_sym("val"))),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_aes_ecb_op",
        al_sym("key"),
        al_sym("blk"),
        int64_t{16},
        int64_t{1}
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_aes256_ecb_decrypt_block",
      sexp(sexp(al_sym("key"), al_sym("val")), sexp(al_sym("blk"), al_sym("val"))),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(
        al_sym("tailcall"),
        "rt_w1d_aes_ecb_op",
        al_sym("key"),
        al_sym("blk"),
        int64_t{32},
        int64_t{1}
      )
    )
  ));
}

/// AES-128 CBC-MAC and AES-128 CTR32BE runtime builtins (`bytes-aes128-cbc-mac`, `bytes-aes128-ctr32be`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_aes_mode_builtins() {
  return sexp(
    sexp(
      al_sym("routine"),
      "rt_w1d_aes_cbcmac_sw_run",
      sexp(sexp(al_sym("$x7"), al_sym("kp"), al_sym("bp"), al_sym("blen"), al_sym("op"))),
      al_sym("->"),
      nullptr,
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")),
      sexp(
        al_sym("let"),
        sexp(
          sexp(al_sym("optr"), al_sym("ptr"), sexp(al_sym("i64->ptr"), al_sym("op"))),
          sexp(al_sym("rk"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{176})),
          sexp(al_sym("rkp"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{704})),
          sexp(al_sym("pl"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64})),
          sexp(al_sym("tmp"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
          sexp(al_sym("pos"), al_sym("i64"), int64_t{0})
        ),
        sexp(al_sym("call-void"), "rt_w1d_aes128_expand_sw", al_sym("kp"), al_sym("rk")),
        sexp(
          al_sym("call-void"),
          "rt_w1d_aes_pack_rk",
          al_sym("rk"),
          int64_t{10},
          al_sym("rkp")
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("pos"), al_sym("blen")),
          sexp(
            al_sym("let"),
            sexp(
              sexp(
                al_sym("cur"),
                al_sym("ptr"),
                sexp(al_sym("i64->ptr"), sexp(al_sym("+"), al_sym("bp"), al_sym("pos")))
              )
            ),
            sexp(
              al_sym("$x3"),
              al_sym("tmp"),
              int64_t{0},
              sexp(
                al_sym("xor"),
                sexp(al_sym("load"), al_sym("i64"), al_sym("optr"), int64_t{0}),
                sexp(al_sym("load"), al_sym("i64"), al_sym("cur"), int64_t{0})
              ),
              int64_t{8},
              sexp(
                al_sym("xor"),
                sexp(al_sym("load"), al_sym("i64"), al_sym("optr"), int64_t{8}),
                sexp(al_sym("load"), al_sym("i64"), al_sym("cur"), int64_t{8})
              )
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_aes_pack1",
              sexp(al_sym("ptr->i64"), al_sym("tmp")),
              al_sym("pl"),
              int64_t{0}
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_aes_enc_planes",
              al_sym("rkp"),
              int64_t{10},
              al_sym("pl")
            ),
            sexp(al_sym("call-void"), "rt_w1d_aes_unpack1", al_sym("pl"), int64_t{0}, al_sym("op"))
          ),
          sexp(al_sym("$x23"), al_sym("pos"), int64_t{16})
        ),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("tmp"), int64_t{16}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("pl"), int64_t{64}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rkp"), int64_t{704}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rk"), int64_t{176})
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_w1d_aes_ctr_sw_run",
      sexp(
        sexp(
          al_sym("$x7"),
          al_sym("kp"),
          al_sym("ivp"),
          al_sym("dp"),
          al_sym("dlen"),
          al_sym("op")
        )
      ),
      al_sym("->"),
      nullptr,
      sexp(al_sym("attrs"), al_sym("noguard"), al_sym("noinline")),
      sexp(
        al_sym("let"),
        sexp(
          sexp(al_sym("rk"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{176})),
          sexp(al_sym("rkp"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{704})),
          sexp(al_sym("pl"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64})),
          sexp(al_sym("ctr"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{16})),
          sexp(al_sym("ks"), al_sym("ptr"), sexp(al_sym("alloca"), int64_t{64})),
          sexp(al_sym("pos"), al_sym("i64"), int64_t{0})
        ),
        sexp(al_sym("call-void"), "rt_w1d_aes128_expand_sw", al_sym("kp"), al_sym("rk")),
        sexp(
          al_sym("call-void"),
          "rt_w1d_aes_pack_rk",
          al_sym("rk"),
          int64_t{10},
          al_sym("rkp")
        ),
        sexp(
          al_sym("memcpy"),
          al_sym("ctr"),
          sexp(al_sym("i64->ptr"), al_sym("ivp")),
          int64_t{16}
        ),
        sexp(
          al_sym("while"),
          sexp(al_sym("<"), al_sym("pos"), al_sym("dlen")),
          sexp(
            al_sym("$x8"),
            sexp(
              al_sym("rem"),
              sexp(al_sym("-"), al_sym("dlen"), al_sym("pos")),
              al_sym("nb0"),
              sexp(al_sym("shr"), sexp(al_sym("+"), al_sym("rem"), int64_t{15}), int64_t{4}),
              al_sym("nb"),
              sexp(
                al_sym("if"),
                sexp(al_sym(">"), al_sym("nb0"), int64_t{4}),
                int64_t{4},
                al_sym("nb0")
              ),
              al_sym("l"),
              int64_t{0}
            ),
            sexp(
              al_sym("while"),
              sexp(al_sym("<"), al_sym("l"), al_sym("nb")),
              sexp(
                al_sym("call-void"),
                "rt_w1d_aes_pack1",
                sexp(al_sym("ptr->i64"), al_sym("ctr")),
                al_sym("pl"),
                sexp(al_sym("shl"), al_sym("l"), int64_t{4})
              ),
              sexp(
                al_sym("store"),
                al_sym("i32"),
                al_sym("ctr"),
                int64_t{12},
                sexp(
                  al_sym("bswap32"),
                  sexp(
                    al_sym("trunc"),
                    al_sym("i32"),
                    sexp(
                      al_sym("+"),
                      sexp(
                        al_sym("zext"),
                        al_sym("i64"),
                        sexp(al_sym("bswap32"), sexp(al_sym("load"), al_sym("i32"), al_sym("ctr"), int64_t{12}))
                      ),
                      int64_t{1}
                    )
                  )
                )
              ),
              sexp(al_sym("$x23"), al_sym("l"), int64_t{1})
            ),
            sexp(
              al_sym("call-void"),
              "rt_w1d_aes_enc_planes",
              al_sym("rkp"),
              int64_t{10},
              al_sym("pl")
            ),
            sexp(al_sym("set!"), al_sym("l"), int64_t{0}),
            sexp(
              al_sym("while"),
              sexp(al_sym("<"), al_sym("l"), al_sym("nb")),
              sexp(
                al_sym("call-void"),
                "rt_w1d_aes_unpack1",
                al_sym("pl"),
                sexp(al_sym("shl"), al_sym("l"), int64_t{4}),
                sexp(
                  al_sym("+"),
                  sexp(al_sym("ptr->i64"), al_sym("ks")),
                  sexp(al_sym("shl"), al_sym("l"), int64_t{4})
                )
              ),
              sexp(al_sym("$x23"), al_sym("l"), int64_t{1})
            ),
            sexp(
              al_sym("$x9"),
              sexp(
                al_sym("chunk"),
                sexp(
                  al_sym("if"),
                  sexp(al_sym(">="), al_sym("rem"), int64_t{64}),
                  int64_t{64},
                  al_sym("rem")
                ),
                al_sym("j"),
                int64_t{0}
              ),
              sexp(
                al_sym("while"),
                sexp(al_sym("<="), sexp(al_sym("+"), al_sym("j"), int64_t{8}), al_sym("chunk")),
                sexp(
                  al_sym("store"),
                  al_sym("i64"),
                  sexp(
                    al_sym("i64->ptr"),
                    sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("pos"), al_sym("j")))
                  ),
                  int64_t{0},
                  sexp(
                    al_sym("xor"),
                    sexp(
                      al_sym("$x6"),
                      sexp(al_sym("+"), al_sym("dp"), sexp(al_sym("+"), al_sym("pos"), al_sym("j"))),
                      int64_t{0}
                    ),
                    sexp(al_sym("load"), al_sym("i64"), al_sym("ks"), al_sym("j"))
                  )
                ),
                sexp(al_sym("$x23"), al_sym("j"), int64_t{8})
              ),
              sexp(
                al_sym("while"),
                sexp(al_sym("<"), al_sym("j"), al_sym("chunk")),
                sexp(
                  al_sym("$x4"),
                  sexp(
                    al_sym("i64->ptr"),
                    sexp(al_sym("+"), al_sym("op"), sexp(al_sym("+"), al_sym("pos"), al_sym("j")))
                  ),
                  int64_t{0},
                  sexp(
                    al_sym("xor"),
                    sexp(
                      al_sym("$x5"),
                      sexp(
                        al_sym("i64->ptr"),
                        sexp(al_sym("+"), al_sym("dp"), sexp(al_sym("+"), al_sym("pos"), al_sym("j")))
                      ),
                      int64_t{0}
                    ),
                    sexp(al_sym("$x5"), al_sym("ks"), al_sym("j"))
                  )
                ),
                sexp(al_sym("$x23"), al_sym("j"), int64_t{1})
              ),
              sexp(al_sym("$x23"), al_sym("pos"), al_sym("chunk"))
            )
          )
        ),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("ctr"), int64_t{16}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("ks"), int64_t{64}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("pl"), int64_t{64}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rkp"), int64_t{704}),
        sexp(al_sym("call-void"), "rt_w1d_aead_zero_buf", al_sym("rk"), int64_t{176})
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_aes128_cbc_mac",
      sexp(
        sexp(al_sym("key"), al_sym("val")),
        sexp(al_sym("iv"), al_sym("val")),
        sexp(al_sym("blks"), al_sym("val"))
      ),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("wk"),
          sexp(al_sym("val->i64"), al_sym("key")),
          al_sym("wi"),
          sexp(al_sym("val->i64"), al_sym("iv")),
          al_sym("wb"),
          sexp(al_sym("val->i64"), al_sym("blks"))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wk"), int64_t{7}), int64_t{2}),
            sexp(
              al_sym("or"),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wi"), int64_t{7}), int64_t{2}),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wb"), int64_t{7}), int64_t{2})
            )
          ),
          sexp(al_sym("call-void"), "rt_err_not_str"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("!="),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wk"), int64_t{2}), int64_t{8}),
            int64_t{16}
          ),
          sexp(
            al_sym("call-void"),
            "rt_fatal_str",
            sexp(al_sym("data"), "rt_d_aes128_cbc_bad_key")
          ),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("ilen"),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wi"), int64_t{2}), int64_t{8}),
            al_sym("blen"),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wb"), int64_t{2}), int64_t{8})
          ),
          sexp(
            al_sym("$x11"),
            sexp(al_sym("!="), al_sym("ilen"), int64_t{16}),
            sexp(
              al_sym("call-void"),
              "rt_fatal_str",
              sexp(al_sym("data"), "rt_d_aes128_cbc_bad_iv")
            ),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(
            al_sym("$x11"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("blen"), int64_t{15}), int64_t{0}),
            sexp(
              al_sym("call-void"),
              "rt_fatal_str",
              sexp(al_sym("data"), "rt_d_aes128_cbc_bad_blks")
            ),
            sexp(al_sym("ret"), sexp(nullptr))
          ),
          sexp(
            al_sym("$x9"),
            sexp(al_sym("nblks"), sexp(al_sym("shr"), al_sym("blen"), int64_t{4})),
            sexp(
              al_sym("if"),
              sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
              sexp(
                al_sym("call-void"),
                "rt_w1d_sb_charge",
                sexp(al_sym("+"), int64_t{1}, al_sym("nblks"))
              )
            ),
            sexp(
              al_sym("let*"),
              sexp(
                sexp(al_sym("out"), al_sym("val"), sexp(al_sym("call"), "rt_str_alloc", int64_t{16})),
                sexp(
                  al_sym("$x2"),
                  al_sym("kp"),
                  sexp(
                    al_sym("+"),
                    sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("key")), int64_t{2}),
                    int64_t{16}
                  ),
                  al_sym("ivp"),
                  sexp(
                    al_sym("+"),
                    sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("iv")), int64_t{2}),
                    int64_t{16}
                  ),
                  al_sym("bp"),
                  sexp(
                    al_sym("+"),
                    sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("blks")), int64_t{2}),
                    int64_t{16}
                  ),
                  al_sym("op"),
                  sexp(
                    al_sym("+"),
                    sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2}),
                    int64_t{16}
                  ),
                  al_sym("fl"),
                  sexp(al_sym("call"), "rt_w1d_aead_hw_flags")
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
                    al_sym("kp"),
                    int64_t{8},
                    al_sym("ivp"),
                    int64_t{16},
                    al_sym("bp"),
                    int64_t{24},
                    al_sym("nblks"),
                    int64_t{32},
                    al_sym("op")
                  ),
                  sexp(
                    al_sym("call"),
                    "rt_aead_aes128_cbcmac_hw",
                    sexp(al_sym("ptr->i64"), al_sym("ctx"))
                  )
                ),
                sexp(
                  al_sym("progn"),
                  sexp(
                    al_sym("memcpy"),
                    sexp(al_sym("i64->ptr"), al_sym("op")),
                    sexp(al_sym("i64->ptr"), al_sym("ivp")),
                    int64_t{16}
                  ),
                  sexp(
                    al_sym("$x11"),
                    sexp(al_sym(">"), al_sym("nblks"), int64_t{0}),
                    sexp(
                      al_sym("call-void"),
                      "rt_w1d_aes_cbcmac_sw_run",
                      al_sym("kp"),
                      al_sym("bp"),
                      al_sym("blen"),
                      al_sym("op")
                    ),
                    sexp(al_sym("call-void"), "rt_w1d_aes_scrub_stack")
                  )
                )
              ),
              sexp(al_sym("ret"), al_sym("out"))
            )
          )
        )
      )
    ),
    sexp(
      al_sym("routine"),
      "rt_b_bytes_aes128_ctr32be",
      sexp(
        sexp(al_sym("key"), al_sym("val")),
        sexp(al_sym("iv"), al_sym("val")),
        sexp(al_sym("data"), al_sym("val"))
      ),
      al_sym("->"),
      sexp(al_sym("val")),
      sexp(
        al_sym("$x9"),
        sexp(
          al_sym("wk"),
          sexp(al_sym("val->i64"), al_sym("key")),
          al_sym("wi"),
          sexp(al_sym("val->i64"), al_sym("iv")),
          al_sym("wd"),
          sexp(al_sym("val->i64"), al_sym("data"))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("or"),
            sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wk"), int64_t{7}), int64_t{2}),
            sexp(
              al_sym("or"),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wi"), int64_t{7}), int64_t{2}),
              sexp(al_sym("!="), sexp(al_sym("and"), al_sym("wd"), int64_t{7}), int64_t{2})
            )
          ),
          sexp(al_sym("call-void"), "rt_err_not_str"),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("!="),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wk"), int64_t{2}), int64_t{8}),
            int64_t{16}
          ),
          sexp(
            al_sym("call-void"),
            "rt_fatal_str",
            sexp(al_sym("data"), "rt_d_aes128_ctr_bad_key")
          ),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x11"),
          sexp(
            al_sym("!="),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wi"), int64_t{2}), int64_t{8}),
            int64_t{16}
          ),
          sexp(
            al_sym("call-void"),
            "rt_fatal_str",
            sexp(al_sym("data"), "rt_d_aes128_ctr_bad_iv")
          ),
          sexp(al_sym("ret"), sexp(nullptr))
        ),
        sexp(
          al_sym("$x9"),
          sexp(
            al_sym("dlen"),
            sexp(al_sym("$x6"), sexp(al_sym("-"), al_sym("wd"), int64_t{2}), int64_t{8})
          ),
          sexp(
            al_sym("if"),
            sexp(al_sym("=="), sexp(al_sym("tc-load"), al_sym("sandbox")), int64_t{2}),
            sexp(
              al_sym("call-void"),
              "rt_w1d_sb_charge",
              sexp(al_sym("+"), int64_t{1}, sexp(al_sym("shr"), al_sym("dlen"), int64_t{4}))
            )
          ),
          sexp(
            al_sym("$x14"),
            sexp(al_sym("=="), al_sym("dlen"), int64_t{0}),
            sexp(al_sym("call"), "rt_str_alloc", int64_t{0})
          ),
          sexp(
            al_sym("let*"),
            sexp(
              sexp(
                al_sym("out"),
                al_sym("val"),
                sexp(al_sym("call"), "rt_str_alloc_any", al_sym("dlen"))
              ),
              sexp(
                al_sym("$x2"),
                al_sym("kp"),
                sexp(
                  al_sym("+"),
                  sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("key")), int64_t{2}),
                  int64_t{16}
                ),
                al_sym("ivp"),
                sexp(
                  al_sym("+"),
                  sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("iv")), int64_t{2}),
                  int64_t{16}
                ),
                al_sym("dp"),
                sexp(
                  al_sym("+"),
                  sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("data")), int64_t{2}),
                  int64_t{16}
                ),
                al_sym("op"),
                sexp(
                  al_sym("+"),
                  sexp(al_sym("-"), sexp(al_sym("val->i64"), al_sym("out")), int64_t{2}),
                  int64_t{16}
                ),
                al_sym("fl"),
                sexp(al_sym("call"), "rt_w1d_aead_hw_flags")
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
                  al_sym("kp"),
                  int64_t{8},
                  al_sym("ivp"),
                  int64_t{16},
                  al_sym("dp"),
                  int64_t{24},
                  al_sym("dlen"),
                  int64_t{32},
                  al_sym("op")
                ),
                sexp(al_sym("call"), "rt_aead_aes128_ctr_hw", sexp(al_sym("ptr->i64"), al_sym("ctx")))
              ),
              sexp(
                al_sym("progn"),
                sexp(
                  al_sym("call-void"),
                  "rt_w1d_aes_ctr_sw_run",
                  al_sym("kp"),
                  al_sym("ivp"),
                  al_sym("dp"),
                  al_sym("dlen"),
                  al_sym("op")
                ),
                sexp(al_sym("call-void"), "rt_w1d_aes_scrub_stack")
              )
            ),
            sexp(al_sym("ret"), al_sym("out"))
          )
        )
      )
    )
  );
}

/// Decode a 56-bit little-endian integer (up to 7 non-NUL ASCII bytes) onto reversed byte-string list `acc`.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_u7w(auto w, auto k, auto acc) {
  if (k == int64_t{7}) {
    return acc;
  } else {
    const auto b = (w & int64_t{255});
    return xa_air_rt_w1d_u7w(
      al_shr(w, int64_t{8}),
      (k + int64_t{1}),
      al_if((b == int64_t{0}), [&]() { return acc; }, [&]() { return al_cons(al_bytes_byte(b), acc); })
    );
  }
}

/// Decode a list of 7-byte packed fixnums into a string and parse into AIR S-expressions (zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_u7_lp(auto ws, auto acc) {
  if (al_is_null(ws)) {
    return al_bytes_concat(al_reverse(acc));
  } else {
    return xa_air_rt_w1d_u7_lp(al_tail(ws), xa_air_rt_w1d_u7w(al_head(ws), int64_t{0}, acc));
  }
}

/// Unpack 7-byte fixnum chunks from `.text` and parse into Alien-S v2 routines with zero static `.data`/`.bss` footprint.
[[nodiscard]] AlVal xa_air_rt_w1d_parse7(auto ws) {
  return xa_std_parse_lisp(xa_air_rt_w1d_u7_lp(ws, nullptr));
}

/// Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-aes-ccm-builtins` (in `.text`, zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_aes_ccm_builtins_0() {
  return al_list(
    int64_t{31078196345532968LL},
    int64_t{33600475964252261LL},
    int64_t{26860396423898161LL},
    int64_t{11584592526205282LL},
    int64_t{27432987452648736LL},
    int64_t{32779057932282220LL},
    int64_t{33046300561798002LL},
    int64_t{32210666125554273LL},
    int64_t{9052753598182501LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{26859288607680095LL},
    int64_t{28191616153056371LL},
    int64_t{32776588196148321LL},
    int64_t{13919153121354847LL},
    int64_t{26860396423886898LL},
    int64_t{9052455902142818LL},
    int64_t{31006367295042088LL},
    int64_t{11294360224754793LL},
    int64_t{28550371852250994LL},
    int64_t{13923525718057504LL},
    int64_t{27407996164464484LL},
    int64_t{10177251964515173LL},
    int64_t{29590539760318328LL},
    int64_t{30997914526445686LL},
    int64_t{11659659931840288LL},
    int64_t{11584592992346153LL},
    int64_t{32495466816022560LL},
    int64_t{32195304219438624LL},
    int64_t{9119801085536612LL},
    int64_t{13546456241486888LL},
    int64_t{11668453100888105LL},
    int64_t{11294623291416617LL},
    int64_t{11593389928554556LL},
    int64_t{9062387305162784LL},
    int64_t{30511586794692904LL},
    int64_t{28547892241838624LL},
    int64_t{33904966429581428LL},
    int64_t{27347192565231648LL},
    int64_t{14672301441117292LL},
    int64_t{10177217756211504LL},
    int64_t{9139640529335160LL},
    int64_t{9068911230918704LL},
    int64_t{9066783880279657LL},
    int64_t{30997655989547108LL},
    int64_t{31655391275397920LL},
    int64_t{30518463015952425LL},
    int64_t{28536035251200544LL},
    int64_t{13919153121354849LL},
    int64_t{30790046686591026LL},
    int64_t{9045095502275425LL},
    int64_t{29623237469302824LL},
    int64_t{11672915319731254LL},
    int64_t{30506375987603753LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{27693809326711135LL},
    int64_t{33622375754984803LL},
    int64_t{30153154762207839LL},
    int64_t{32413742111400048LL},
    int64_t{11597787936353384LL},
    int64_t{9052457211947296LL},
    int64_t{11294399018837032LL},
    int64_t{9126385140657761LL},
    int64_t{32762612502505778LL},
    int64_t{9139640529856544LL},
    int64_t{30506122455708784LL},
    int64_t{13568112559615852LL},
    int64_t{33816751962138921LL},
    int64_t{13546500602929203LL},
    int64_t{29590297989114656LL},
    int64_t{28182914795597942LL},
    int64_t{9128283848450160LL},
    int64_t{9052762132197939LL},
    int64_t{9605799255040808LL},
    int64_t{28254585724302450LL},
    int64_t{15817786666606943LL},
    int64_t{33610281379980127LL},
    int64_t{12792218375430178LL},
    int64_t{32760087264520510LL},
    int64_t{27910141288982904LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{26867002050044977LL},
    int64_t{26871460193793123LL},
    int64_t{31642983152383346LL},
    int64_t{31635287880132896LL},
    int64_t{11586036922609184LL},
    int64_t{33055108365297961LL},
    int64_t{32125669881047412LL},
    int64_t{27970906625630068LL},
    int64_t{28258983854697827LL},
    int64_t{15613220406960162LL},
    int64_t{32780217444494112LL},
    int64_t{30434964539455025LL},
    int64_t{11586019591745125LL},
    int64_t{9052451571117344LL},
    int64_t{9134134671991080LL},
    int64_t{28273260578172782LL},
    int64_t{9069287908581417LL},
    int64_t{29400013757378088LL},
    int64_t{14672357309030514LL},
    int64_t{27347192464547881LL},
    int64_t{9128581139555438LL},
    int64_t{29598991149249841LL},
    int64_t{28831532385312870LL},
    int64_t{27412096730345504LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{27407996164464484LL},
    int64_t{9130804657681253LL},
    int64_t{27619964847682927LL},
    int64_t{13841891039518832LL},
    int64_t{11294360229144096LL},
    int64_t{32686548631709289LL},
    int64_t{30443416079835244LL},
    int64_t{33040496886576229LL},
    int64_t{11294675020292198LL},
    int64_t{9114278953774177LL},
    int64_t{11294360224740913LL},
    int64_t{28839511931975716LL},
    int64_t{9068910152265760LL},
    int64_t{30792291960498480LL},
    int64_t{28839511936561251LL},
    int64_t{17501150830471200LL},
    int64_t{9054650597799024LL},
    int64_t{30514141288493154LL},
    int64_t{11585777903758880LL},
    int64_t{11294361353723945LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{30790050914775415LL},
    int64_t{30153154845040991LL},
    int64_t{15254024998559856LL},
    int64_t{17501418159089696LL},
    int64_t{28839511932024425LL},
    int64_t{9061269138120745LL},
    int64_t{27412096730360934LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{26850492262997860LL},
    int64_t{33040734306329978LL},
    int64_t{9119853598220902LL},
    int64_t{11585730806101553LL},
    int64_t{29682920284366880LL},
    int64_t{26868156335154542LL},
    int64_t{30790050914775415LL},
    int64_t{11294331136732511LL},
    int64_t{31560877420470568LL},
    int64_t{33816751962157684LL},
    int64_t{15254024998559799LL},
    int64_t{12701735112697376LL},
    int64_t{27347191335493694LL},
    int64_t{31364808069772404LL},
    int64_t{9052710647199079LL},
    int64_t{11294365781945384LL},
    int64_t{31642983421453352LL},
    int64_t{9117568898705440LL},
    int64_t{29117684078884457LL},
    int64_t{31646281800622195LL},
    int64_t{9117568898705440LL},
    int64_t{29117684078884457LL},
    int64_t{30520381894303859LL},
    int64_t{27425583061298789LL},
    int64_t{27338481364181092LL},
    int64_t{11600058670868338LL},
    int64_t{31362642013610272LL},
    int64_t{9064607551349857LL},
    int64_t{14691813745455713LL},
    int64_t{9128581143797801LL},
    int64_t{29590488058129448LL},
    int64_t{32483363275158582LL},
    int64_t{31648480824013600LL},
    int64_t{9117568898705440LL},
    int64_t{29117684078884457LL},
    int64_t{31560558666063987LL},
    int64_t{31362642013480300LL},
    int64_t{9064607551349857LL},
    int64_t{15819912675553889LL},
    int64_t{9128581145042985LL},
    int64_t{29590488058129448LL},
    int64_t{32483363275158582LL},
    int64_t{33332932638029088LL},
    int64_t{13827652177652833LL},
    int64_t{11661855935045685LL},
    int64_t{11294360341605152LL},
    int64_t{32216172273759586LL},
    int64_t{27988534159812640LL},
    int64_t{9052456234328161LL},
    int64_t{14696523932197416LL},
    int64_t{17501418159089696LL},
    int64_t{28839511932024425LL},
    int64_t{33816751962138921LL},
    int64_t{12723782249095219LL},
    int64_t{33054757425016894LL},
    int64_t{9060113943245172LL},
    int64_t{9052485930459184LL},
    int64_t{33040462717133864LL},
    int64_t{15797989766340710LL},
    int64_t{33816751962140704LL},
    int64_t{13546423310229556LL},
    int64_t{29598992378570784LL},
    int64_t{30506088594415718LL},
    int64_t{15235010015555173LL},
    int64_t{31287841009967156LL},
    int64_t{9126395119149170LL},
    int64_t{12710493775491880LL},
    int64_t{14109407355630624LL},
    int64_t{11596687268192297LL},
    int64_t{27433279509309472LL},
    int64_t{11585730806620268LL},
    int64_t{31634518895831072LL},
    int64_t{12229268422008953LL},
    int64_t{11594489272820256LL},
    int64_t{17501150830471200LL},
    int64_t{11664092338222192LL},
    int64_t{9052753379487264LL},
    int64_t{9118715554068264LL},
    int64_t{33332933743885352LL},
    int64_t{33816751962156129LL},
    int64_t{11294623496544308LL},
    int64_t{11658260120674349LL},
    int64_t{11294614789105696LL},
    int64_t{28548201484281971LL},
    int64_t{9126395119149166LL},
    int64_t{14109109992497259LL},
    int64_t{10177217756214581LL},
    int64_t{13827918332637816LL},
    int64_t{30506375987603753LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{28536035132793695LL},
    int64_t{31279389620576883LL},
    int64_t{29662763042305141LL},
    int64_t{28745843207057696LL},
    int64_t{9119801085536620LL},
    int64_t{31073763598548520LL},
    int64_t{33816751962140704LL},
    int64_t{31073763716505656LL},
    int64_t{16932618224871456LL},
    int64_t{15235307262468384LL},
    int64_t{14109110110270005LL},
    int64_t{16932618224871456LL},
    int64_t{14672357309047072LL},
    int64_t{14134454863018290LL},
    int64_t{13827690698716729LL},
    int64_t{30224973891709232LL},
    int64_t{11294623291416677LL},
    int64_t{15253663008694332LL},
    int64_t{9052753379485728LL},
    int64_t{11294361386314849LL},
    int64_t{30513785042182189LL},
    int64_t{28548137054989925LL},
    int64_t{33816751962138990LL},
    int64_t{13546423310229555LL},
    int64_t{11593388983857184LL},
    int64_t{17214093201582112LL},
    int64_t{9128581144256573LL},
    int64_t{31369548449982770LL},
    int64_t{14768795476323943LL},
    int64_t{9060114970796576LL},
    int64_t{32413741910745384LL},
    int64_t{31073763598561896LL},
    int64_t{14976663169873952LL},
    int64_t{14768795476306217LL},
    int64_t{9061214482424352LL},
    int64_t{30506089236554024LL},
    int64_t{11598976635661925LL},
    int64_t{9119801085536553LL},
    int64_t{28548167121059112LL},
    int64_t{31569315987071086LL},
    int64_t{10177218917920626LL},
    int64_t{9119853598225528LL},
    int64_t{9052507757223984LL},
    int64_t{33040462733911080LL},
    int64_t{14695188193681510LL},
    int64_t{32210693283913769LL},
    int64_t{27619947700625509LL},
    int64_t{27628666462692981LL},
    int64_t{9062395764897651LL},
    int64_t{9116525322728488LL},
    int64_t{28548137055564649LL},
    int64_t{11294360224737646LL},
    int64_t{11294657622274672LL},
    int64_t{28839511932041252LL},
    int64_t{11598976635645984LL},
    int64_t{27619957443668000LL},
    int64_t{14973287610214005LL},
    int64_t{31371760358140213LL},
    int64_t{9064607551350130LL},
    int64_t{11294398732465506LL},
    int64_t{14696555088409442LL},
    int64_t{11586028169879840LL},
    int64_t{28548991753464105LL},
    int64_t{31569317333066605LL},
    int64_t{28839511931449972LL},
    int64_t{9052753379485728LL},
    int64_t{31593561262025000LL},
    int64_t{9052761897333364LL},
    int64_t{11294361235710324LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{30790050914775415LL},
    int64_t{30153154845040991LL},
    int64_t{15254024998559856LL},
    int64_t{12701769321243168LL},
    int64_t{11294361352806449LL},
    int64_t{27338524074206825LL},
    int64_t{30224973896246636LL},
    int64_t{30506375987603813LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{28541532690932575LL},
    int64_t{9130804657677413LL},
    int64_t{11294416198464879LL},
    int64_t{27430755414122539LL},
    int64_t{9056849616266603LL},
    int64_t{27430755380849761LL},
    int64_t{11659659927184747LL},
    int64_t{27412096730343721LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{28815371048017764LL},
    int64_t{31642983151723877LL},
    int64_t{9066785289891616LL},
    int64_t{31073763850219632LL},
    int64_t{27910141293389344LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{28254585724298289LL},
    int64_t{27689479982905951LL},
    int64_t{28839511930857077LL},
    int64_t{9052456016556320LL},
    int64_t{31078196345532968LL},
    int64_t{33600475964252261LL},
    int64_t{26860396423898161LL},
    int64_t{11303117550155122LL},
    int64_t{32774381975859809LL},
    int64_t{15613220406438258LL},
    int64_t{26867018140512032LL},
    int64_t{9052457177280623LL},
    int64_t{14696524061621805LL},
    int64_t{32216190540062761LL},
    int64_t{27432159852503155LL},
    int64_t{28547892241851506LL},
    int64_t{33816752095767156LL},
    int64_t{30443416200814642LL},
    int64_t{31915941392834927LL},
    int64_t{29598991334664480LL},
    int64_t{32216172773323830LL},
    int64_t{17501392070912032LL},
    int64_t{27413196242695785LL},
    int64_t{26868156335153524LL},
    int64_t{26850492262997860LL},
    int64_t{29099040803092328LL},
    int64_t{13546160038421107LL},
    int64_t{10177218884280361LL},
    int64_t{9060414439698808LL},
    int64_t{30506375987605606LL},
    int64_t{33600475964252268LL},
    int64_t{28254585724298289LL},
    int64_t{27422259685058655LL},
    int64_t{30153183663911783LL},
    int64_t{28254628854898800LL},
    int64_t{32194938287843616LL},
    int64_t{30997608711353191LL},
    int64_t{28254628854898800LL},
    int64_t{32194938287843616LL},
    int64_t{30997608845570919LL},
    int64_t{31362642013480300LL},
    int64_t{9064607551349857LL},
    int64_t{15253664187249249LL},
    int64_t{30443417274228777LL},
    int64_t{14696523931869551LL},
    int64_t{14109428864409888LL},
    int64_t{31073763598543156LL},
    int64_t{9117568898705440LL},
    int64_t{29117684078884457LL},
    int64_t{31560558699552883LL},
    int64_t{28254628854898800LL},
    int64_t{32194938287843616LL},
    int64_t{9052486264451943LL},
    int64_t{30443417240956016LL},
    int64_t{14696523931869551LL},
    int64_t{14672378817831200LL},
    int64_t{31073763917310264LL},
    int64_t{9117568898705440LL},
    int64_t{29117684078884457LL},
    int64_t{30434658859950195LL},
    int64_t{9056849620656502LL},
    int64_t{31073763816650033LL},
    int64_t{11594489356296233LL},
    int64_t{32774381993404448LL},
    int64_t{31362935157170290LL},
    int64_t{11585795414581603LL},
    int64_t{32774380851374112LL},
    int64_t{11294361487876210LL},
    int64_t{9133043677687156LL},
    int64_t{32404993297641512LL},
    int64_t{9052456234328180LL},
    int64_t{32216172270220072LL},
    int64_t{9054969834514464LL},
    int64_t{11585769628005491LL},
    int64_t{9063790350442537LL},
    int64_t{9060114059243617LL},
    int64_t{10177217756667960LL},
    int64_t{13546191042131064LL},
    int64_t{27433279509309472LL},
    int64_t{11294360225259628LL},
    int64_t{9140722866152813LL},
    int64_t{27338443716849704LL},
    int64_t{29598991149768752LL},
    int64_t{32216172773323830LL},
    int64_t{30520381897993760LL},
    int64_t{30796393520655973LL},
    int64_t{15261737462819952LL},
    int64_t{28826068684387885LL},
    int64_t{11294614789105696LL},
    int64_t{28268861235150113LL},
    int64_t{9052494523819552LL},
    int64_t{32686548631693616LL},
    int64_t{9052485934015852LL},
    int64_t{28548137056287784LL},
    int64_t{11585761056006254LL},
    int64_t{9053878660900896LL},
    int64_t{31560873074501672LL},
    int64_t{30518462025593460LL},
    int64_t{14134437266678639LL},
    int64_t{33904966429059369LL},
    int64_t{27347192565231648LL},
    int64_t{15516726371249260LL},
    int64_t{33816751962138930LL},
    int64_t{9134121718784050LL},
    int64_t{9075541317937448LL},
    int64_t{11593389894364257LL},
    int64_t{11294614789105696LL},
    int64_t{15816612928561195LL},
    int64_t{9052753379483936LL},
    int64_t{15253718625236273LL},
    int64_t{11585731024724009LL},
    int64_t{29308807303931936LL},
    int64_t{31287841126380132LL},
    int64_t{11294623291416690LL},
    int64_t{9128581143797822LL},
    int64_t{13546207500577072LL},
    int64_t{11294674931687465LL},
    int64_t{29400013757769843LL},
    int64_t{30526979030130802LL},
    int64_t{13827635165556325LL},
    int64_t{12710492547260457LL}
  );
}

/// Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-aes-ccm-builtins` (in `.text`, zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_aes_ccm_builtins_1() {
  return al_list(
    int64_t{13827923722529824LL},
    int64_t{30724891056089385LL},
    int64_t{11294705017122149LL},
    int64_t{28261985048228976LL},
    int64_t{29598991149768818LL},
    int64_t{32216172773323830LL},
    int64_t{30520381897993760LL},
    int64_t{33816751962156645LL},
    int64_t{11593389840015417LL},
    int64_t{28548172627781664LL},
    int64_t{30434941959153696LL},
    int64_t{10177217760616822LL},
    int64_t{9132974823978104LL},
    int64_t{30153235337588008LL},
    int64_t{9117624493940777LL},
    int64_t{30522582145463080LL},
    int64_t{30514141288492645LL},
    int64_t{9052456182901536LL},
    int64_t{11294360225527090LL},
    int64_t{9124985296812068LL},
    int64_t{29598991149246769LL},
    int64_t{30506088594415718LL},
    int64_t{11294360341605989LL},
    int64_t{11294657622274672LL},
    int64_t{32198545724700708LL},
    int64_t{31069072405180704LL},
    int64_t{9132992188915812LL},
    int64_t{11602185987386465LL},
    int64_t{9052456217817632LL},
    int64_t{28261985199596584LL},
    int64_t{27347191570964594LL},
    int64_t{31073763598558318LL},
    int64_t{9052456217817632LL},
    int64_t{34182044521426216LL},
    int64_t{9054969834514464LL},
    int64_t{11602257694057576LL},
    int64_t{17501150830471200LL},
    int64_t{11664036503647344LL},
    int64_t{9052753379483936LL},
    int64_t{31569316259832872LL},
    int64_t{31633087727673441LL},
    int64_t{13827643587720047LL},
    int64_t{11661855934193720LL},
    int64_t{9119801085536553LL},
    int64_t{13546401747189288LL},
    int64_t{32489904712196137LL},
    int64_t{32216172403389541LL},
    int64_t{11294674751332395LL},
    int64_t{30506088494342187LL},
    int64_t{32695215893081701LL},
    int64_t{15878186523850098LL},
    int64_t{11647608248938528LL},
    int64_t{10177217756211497LL},
    int64_t{9139640529335160LL},
    int64_t{9068911230918704LL},
    int64_t{29623237469302824LL},
    int64_t{9052487019410486LL},
    int64_t{32216172403373617LL},
    int64_t{29308806201163309LL},
    int64_t{9064589147337316LL},
    int64_t{17237216130918696LL},
    int64_t{28552596292856096LL},
    int64_t{13841890012045422LL},
    int64_t{14129962058657056LL},
    int64_t{27620223468382240LL},
    int64_t{9052503114215280LL},
    int64_t{14672366078537780LL},
    int64_t{9128581144780856LL},
    int64_t{15235316015183413LL},
    int64_t{12792218375430196LL},
    int64_t{30808454125218110LL},
    int64_t{30506375987603753LL},
    int64_t{27408026476617836LL},
    int64_t{32481091208372581LL},
    int64_t{27974201633157681LL},
    int64_t{9701439368814957LL},
    int64_t{17501418159089696LL},
    int64_t{33904966296155753LL},
    int64_t{9119801085536553LL},
    int64_t{26867018137156904LL},
    int64_t{11593389894365295LL},
    int64_t{31634518895831072LL},
    int64_t{12723782249095289LL},
    int64_t{12147543822856254LL},
    int64_t{28548201484152608LL},
    int64_t{9127544777943406LL},
    int64_t{11294361386314868LL},
    int64_t{29664996056725540LL},
    int64_t{9122786222040678LL},
    int64_t{9119801085536560LL},
    int64_t{28548218660666664LL},
    int64_t{32413740917334126LL},
    int64_t{28826326381196389LL},
    int64_t{9133022337572966LL},
    int64_t{29590488058129448LL},
    int64_t{13546453353903158LL},
    int64_t{9067088885325865LL},
    int64_t{31560864681175848LL},
    int64_t{11593388737324396LL},
    int64_t{29669733538212137LL},
    int64_t{29590315297957228LL},
    int64_t{9052753379488800LL},
    int64_t{28182825729880872LL},
    int64_t{32210365477971561LL},
    int64_t{11294623245362208LL},
    int64_t{33816751966941048LL},
    int64_t{11656062041333813LL},
    int64_t{11294413089417248LL},
    int64_t{32774509647115881LL},
    int64_t{31648480856907890LL},
    int64_t{28548201479612448LL},
    int64_t{9052456019894382LL},
    int64_t{11294360224737584LL},
    int64_t{9122786273556516LL},
    int64_t{32413740916353329LL},
    int64_t{9125324279346277LL},
    int64_t{32760384559870760LL},
    int64_t{29664962183768096LL},
    int64_t{13827635131999846LL},
    int64_t{29598991149248544LL},
    int64_t{9117624493940838LL},
    int64_t{9125324281167144LL},
    int64_t{31560648724850992LL},
    int64_t{11585760724411756LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{32474506253000564LL},
    int64_t{28563523041717363LL},
    int64_t{28557037338062706LL},
    int64_t{14696524061614707LL},
    int64_t{31279398366756397LL},
    int64_t{31073763850201456LL},
    int64_t{27910141288982825LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{28254585724298289LL},
    int64_t{27689479982905951LL},
    int64_t{32198545723516533LL},
    int64_t{9052775022354976LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{28536034978527071LL},
    int64_t{31369502585218145LL},
    int64_t{32404954441671263LL},
    int64_t{11294360376385652LL},
    int64_t{11658599075177842LL},
    int64_t{31367040055453993LL},
    int64_t{9118715436168306LL},
    int64_t{11661864575594536LL},
    int64_t{9119801085536553LL},
    int64_t{28548218660666664LL},
    int64_t{31569315986677870LL},
    int64_t{10177218917920626LL},
    int64_t{13827666018841720LL},
    int64_t{27910141289504821LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{26860396423898161LL},
    int64_t{31642983152706913LL},
    int64_t{17501418159089696LL},
    int64_t{11593667755390569LL},
    int64_t{28548201484152864LL},
    int64_t{30511586996068462LL},
    int64_t{31369548449982761LL},
    int64_t{14487320499613287LL},
    int64_t{13546189952676640LL},
    int64_t{11294360341592096LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{30790050914775415LL},
    int64_t{30153154845040991LL},
    int64_t{12792218375430256LL},
    int64_t{13617589824940350LL},
    int64_t{12792218375430185LL},
    int64_t{13637381034240318LL},
    int64_t{31569316204847145LL},
    int64_t{14696524431585908LL},
    int64_t{30511585800778528LL},
    int64_t{9064889862070313LL},
    int64_t{13827686688370785LL},
    int64_t{11294623291416617LL},
    int64_t{31348671704481085LL},
    int64_t{9052485934015856LL},
    int64_t{9128589785198632LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{27975284048361311LL},
    int64_t{9045009486405485LL},
    int64_t{31569317231817313LL},
    int64_t{14696524431585908LL},
    int64_t{30511585804776480LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{32481091208962915LL},
    int64_t{31569317181726754LL},
    int64_t{14696524431585908LL},
    int64_t{31648480823894304LL},
    int64_t{31279380934979616LL},
    int64_t{11294361352806512LL},
    int64_t{9122820314986532LL},
    int64_t{29669733538212144LL},
    int64_t{29590315297957228LL},
    int64_t{9052753379488800LL},
    int64_t{29598991338972200LL},
    int64_t{32216172773323830LL},
    int64_t{9130821838120992LL},
    int64_t{31073763850201896LL},
    int64_t{13546160038439200LL},
    int64_t{11294674936932384LL},
    int64_t{9127544778749988LL},
    int64_t{15050270453016937LL},
    int64_t{11586005533487904LL},
    int64_t{14410715396317225LL},
    int64_t{11585730939742496LL},
    int64_t{29114459899830313LL},
    int64_t{30518463015952494LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{32481091208962915LL},
    int64_t{31569317181726754LL},
    int64_t{14696524431585908LL},
    int64_t{31648480823894304LL},
    int64_t{31279380934979616LL},
    int64_t{11294361352806512LL},
    int64_t{29590492638311539LL},
    int64_t{32483363275158582LL},
    int64_t{11664096628847648LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{27970906625630068LL},
    int64_t{9679419306110307LL},
    int64_t{11294679097303328LL},
    int64_t{15315364513739888LL},
    int64_t{28745809926561844LL},
    int64_t{16176170359859564LL},
    int64_t{9119789295609888LL},
    int64_t{9052485933670448LL},
    int64_t{9118715554068264LL},
    int64_t{30526980036246568LL},
    int64_t{28555588823248485LL},
    int64_t{28823050461913460LL},
    int64_t{29664963076237344LL},
    int64_t{32210709204985446LL},
    int64_t{11294674936932384LL},
    int64_t{9127544778749988LL},
    int64_t{15050270453016937LL},
    int64_t{11586005533487904LL},
    int64_t{11294413089417248LL},
    int64_t{32774509647115881LL},
    int64_t{31648480856907890LL},
    int64_t{28548201479612448LL},
    int64_t{9052456019894382LL},
    int64_t{11294360224737584LL},
    int64_t{9122786273556516LL},
    int64_t{28555588823230769LL},
    int64_t{11294644866392436LL},
    int64_t{9135169506927987LL},
    int64_t{28826326383017256LL},
    int64_t{9061213454475366LL},
    int64_t{28826068683663664LL},
    int64_t{11294614789105696LL},
    int64_t{13546444680084797LL},
    int64_t{30522581268832297LL},
    int64_t{9052456132570725LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{32496475861776223LL},
    int64_t{32199723606896492LL},
    int64_t{32481173248827247LL},
    int64_t{12723782249095202LL},
    int64_t{31647382541463614LL},
    int64_t{11661855935176745LL},
    int64_t{9052456015702313LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{28536034978527071LL},
    int64_t{31369502585218145LL},
    int64_t{32404954441671263LL},
    int64_t{11294360477114484LL},
    int64_t{9074532130252393LL},
    int64_t{30511586794692904LL},
    int64_t{9052485929480736LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{28536034978527071LL},
    int64_t{27713681872871283LL},
    int64_t{9688223789118303LL},
    int64_t{32762638272309545LL},
    int64_t{9052456020045600LL},
    int64_t{31078196345532968LL},
    int64_t{33600475964252261LL},
    int64_t{26860396423898161LL},
    int64_t{9045104261361253LL},
    int64_t{31647653140441128LL},
    int64_t{11597882341748325LL},
    int64_t{33249753016510496LL},
    int64_t{31364841032215649LL},
    int64_t{30506457462301550LL},
    int64_t{9117568659365929LL},
    int64_t{28191616270098806LL},
    int64_t{30506457462043745LL},
    int64_t{31073763917832233LL},
    int64_t{11586019513475190LL},
    int64_t{27432987452648736LL},
    int64_t{16176170359859564LL},
    int64_t{33258166958893088LL},
    int64_t{14696524431584353LL},
    int64_t{33530884731005728LL},
    int64_t{12785539801948270LL},
    int64_t{31364807008872766LL},
    int64_t{27434052758102894LL},
    int64_t{17501392070912032LL},
    int64_t{28254567451080297LL},
    int64_t{33258166841450537LL},
    int64_t{14696524431584353LL},
    int64_t{9052697795847200LL},
    int64_t{30506457592001655LL},
    int64_t{32686505921691181LL},
    int64_t{9052457312085356LL},
    int64_t{11294416198706216LL},
    int64_t{9074411871171183LL},
    int64_t{30248803515654440LL},
    int64_t{9052494519416608LL},
    int64_t{17206429806128936LL},
    int64_t{33531137949247520LL},
    int64_t{11595587756957806LL},
    int64_t{9332794055403552LL},
    int64_t{9117624493940797LL},
    int64_t{14109110226149751LL},
    int64_t{11294445989797929LL},
    int64_t{9117662062079585LL},
    int64_t{11585730956503351LL},
    int64_t{33600475964252201LL},
    int64_t{26865958440100913LL},
    int64_t{32216186216542062LL},
    int64_t{9052427078694495LL},
    int64_t{11294416198706216LL},
    int64_t{28268861235150113LL},
    int64_t{9052515999184672LL},
    int64_t{26868156335139120LL},
    int64_t{32213927062679927LL},
    int64_t{33053928529555039LL},
    int64_t{11578322932096877LL},
    int64_t{11294425974319136LL},
    int64_t{33530900547398511LL},
    int64_t{31084431358959723LL},
    int64_t{9128657174734880LL},
    int64_t{11294601916721458LL},
    int64_t{11595588700676141LL},
    int64_t{9056849620135712LL},
    int64_t{30153183814771831LL},
    int64_t{33816751966676332LL},
    int64_t{11602185937690678LL},
    int64_t{11294657588522528LL},
    int64_t{9128622815606820LL},
    int64_t{31073763598543160LL},
    int64_t{31279140730841120LL},
    int64_t{30509386778026081LL},
    int64_t{15331745429745253LL},
    int64_t{9052520293101344LL},
    int64_t{32413742077930612LL},
    int64_t{14390908399153761LL},
    int64_t{13924370546174249LL},
    int64_t{11294674931687478LL},
    int64_t{31073763766320417LL},
    int64_t{16932617198121248LL},
    int64_t{15516782239182368LL},
    int64_t{30520382245576745LL},
    int64_t{9052499099020901LL},
    int64_t{9332793820471592LL},
    int64_t{9128581145043005LL},
    int64_t{9133020994873648LL},
    int64_t{31073763917315112LL},
    int64_t{9075541313926176LL},
    int64_t{15253664103230580LL},
    int64_t{11294445989797929LL},
    int64_t{28548218663235169LL},
    int64_t{11593388733309038LL},
    int64_t{32776588192459049LL},
    int64_t{27975284048361311LL},
    int64_t{11578288571047789LL},
    int64_t{27347192363165728LL},
    int64_t{9074411871167598LL},
    int64_t{31073781017441129LL},
    int64_t{9073342290669600LL},
    int64_t{30526980124666980LL},
    int64_t{32132265939660389LL},
    int64_t{30515219325285477LL},
    int64_t{33816751962138921LL},
    int64_t{31073763850723384LL},
    int64_t{17214093201582112LL},
    int64_t{31647653140439101LL},
    int64_t{28182858944245349LL},
    int64_t{9056849620788588LL},
    int64_t{30526980124666980LL},
    int64_t{33332932637191781LL},
    int64_t{13827652177652833LL},
    int64_t{11661855935045685LL},
    int64_t{28548129879322400LL},
    int64_t{11294623291416686LL},
    int64_t{31348671704481085LL},
    int64_t{9052485934015856LL},
    int64_t{31073763850201896LL},
    int64_t{9052753379488800LL},
    int64_t{9052457177279600LL},
    int64_t{11294416198706216LL},
    int64_t{31560640134935151LL},
    int64_t{9052485934015852LL},
    int64_t{31073763850206760LL},
    int64_t{15822187611891744LL},
    int64_t{9066801391809332LL},
    int64_t{9052457177279604LL},
    int64_t{17214093168369960LL},
    int64_t{9126365109166141LL},
    int64_t{9074536425204018LL},
    int64_t{14977686684658800LL},
    int64_t{11294360225592117LL},
    int64_t{17237216130788961LL},
    int64_t{14390873675951136LL},
    int64_t{31560644799504425LL},
    int64_t{15540708344489324LL},
    int64_t{11585786775484215LL},
    int64_t{33600475964252201LL},
    int64_t{26860396423898161LL},
    int64_t{11294360111178082LL},
    int64_t{31371438102968356LL},
    int64_t{28268861235159668LL},
    int64_t{32780217439954976LL},
    int64_t{14691813661437023LL},
    int64_t{29308758986137641LL},
    int64_t{12789966604087408LL},
    int64_t{29673757944866151LL},
    int64_t{29041866228375661LL},
    int64_t{32783511679759461LL},
    int64_t{13634391400720416LL},
    int64_t{9052702091736096LL},
    int64_t{32413742179508582LL},
    int64_t{11294683324312677LL},
    int64_t{31279173748159087LL},
    int64_t{9128581143688309LL},
    int64_t{17214092174832946LL},
    int64_t{30449202658549821LL},
    int64_t{31069394530754927LL},
    int64_t{14109111321846372LL},
    int64_t{11294445989797929LL},
    int64_t{28254628855243636LL},
    int64_t{12773500728271136LL},
    int64_t{9052727861601636LL},
    int64_t{9073673136777520LL}
  );
}

/// Packed 7-byte ASCII chunk 2 for `xa-air-rt-w1d-aes-ccm-builtins` (in `.text`, zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_aes_ccm_builtins_2() {
  return al_list(
    int64_t{13634391405525102LL},
    int64_t{30997700063797289LL},
    int64_t{11660773598196856LL},
    int64_t{11585765015298089LL},
    int64_t{11294683358308384LL},
    int64_t{27432954505817896LL},
    int64_t{11659674120626284LL},
    int64_t{9119801085536553LL},
    int64_t{32476713577161000LL},
    int64_t{31569315986677876LL},
    int64_t{29317517334245234LL},
    int64_t{30997931728514416LL},
    int64_t{33816751962158200LL},
    int64_t{12723782249095219LL},
    int64_t{31639685960069182LL},
    int64_t{31287841126361392LL},
    int64_t{9126395119149170LL},
    int64_t{11602185787043700LL},
    int64_t{9068910036267296LL},
    int64_t{31073763570513263LL},
    int64_t{32773641845155872LL},
    int64_t{11593388733767778LL},
    int64_t{9043983056709664LL},
    int64_t{15315269806486895LL},
    int64_t{9126365106154804LL},
    int64_t{13634391405391656LL},
    int64_t{9052456015704608LL},
    int64_t{9128589785198632LL},
    int64_t{17237216130918696LL},
    int64_t{31362664612767776LL},
    int64_t{28268862493451361LL},
    int64_t{11595587761237858LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{32474506253000564LL},
    int64_t{29117685289934690LL},
    int64_t{14390593541120613LL},
    int64_t{11294674819164192LL},
    int64_t{9128581143797803LL},
    int64_t{30522582044799784LL},
    int64_t{9052456149347941LL},
    int64_t{11294360224737588LL},
    int64_t{33054756066059635LL},
    int64_t{30518463015952500LL},
    int64_t{32777951111160352LL},
    int64_t{27988534159826802LL},
    int64_t{31279054853136735LL},
    int64_t{11661855934084213LL},
    int64_t{28547892241836329LL},
    int64_t{32194972444797556LL},
    int64_t{9133043677688679LL},
    int64_t{27412402952495400LL},
    int64_t{11294360225461792LL},
    int64_t{14191873861253156LL},
    int64_t{27432987451533344LL},
    int64_t{9064607553301868LL},
    int64_t{11595587761300843LL},
    int64_t{12710492702142240LL},
    int64_t{17501392070912032LL},
    int64_t{31084766215550569LL},
    int64_t{9052494519428451LL},
    int64_t{9056849616855407LL},
    int64_t{29623237367395880LL},
    int64_t{11650843449242678LL},
    int64_t{14184177279250976LL},
    int64_t{27432987451533344LL},
    int64_t{9064607553301868LL},
    int64_t{14109110936297828LL},
    int64_t{12710493725597737LL},
    int64_t{17501392070912032LL},
    int64_t{32780217440548457LL},
    int64_t{9052456016289833LL},
    int64_t{32194938275374120LL},
    int64_t{12147542710055783LL},
    int64_t{15253663096991520LL},
    int64_t{9054650593976361LL},
    int64_t{11600058666610287LL},
    int64_t{28548192890401056LL},
    int64_t{12147542778323054LL},
    int64_t{15253663096336160LL},
    int64_t{30506088393809961LL},
    int64_t{11294390473485925LL},
    int64_t{13827674664280107LL},
    int64_t{31560623156373814LL},
    int64_t{9066801060013420LL},
    int64_t{11294361386314868LL},
    int64_t{27991539359250468LL},
    int64_t{9126412000897056LL},
    int64_t{28201886443401762LL},
    int64_t{33058326457836383LL},
    int64_t{32483363275154030LL},
    int64_t{9129722326493216LL},
    int64_t{26867018135844401LL},
    int64_t{9052457177280623LL},
    int64_t{17237216130918696LL},
    int64_t{9052490228265504LL},
    int64_t{33054757457588776LL},
    int64_t{31369548449982836LL},
    int64_t{9119801085554279LL},
    int64_t{32476713577161000LL},
    int64_t{29317516172992628LL},
    int64_t{29309081868250480LL},
    int64_t{32132265939644528LL},
    int64_t{30515219325285477LL},
    int64_t{11585730806098217LL},
    int64_t{11294360224737577LL},
    int64_t{28550371852250994LL},
    int64_t{26848284902564384LL},
    int64_t{27408021968943458LL},
    int64_t{27970717659263845LL},
    int64_t{32195300124749155LL},
    int64_t{9045048140591967LL},
    int64_t{33249753016510504LL},
    int64_t{31364841032215649LL},
    int64_t{30506457462301550LL},
    int64_t{9117568659365929LL},
    int64_t{31569315990626678LL},
    int64_t{9052744723079284LL},
    int64_t{33249705771955240LL},
    int64_t{17501064708844641LL},
    int64_t{9052744723081248LL},
    int64_t{27412390016545832LL},
    int64_t{26868156335156332LL},
    int64_t{30790050914775415LL},
    int64_t{9703681694786911LL},
    int64_t{9140675750670368LL},
    int64_t{27338692572901230LL},
    int64_t{32686781767902305LL},
    int64_t{11294360229274988LL},
    int64_t{28550371852250994LL},
    int64_t{26848284902564384LL},
    int64_t{27408021968943458LL},
    int64_t{27970717659263845LL},
    int64_t{32195300124749155LL},
    int64_t{9045056798355295LL},
    int64_t{33249753016510504LL},
    int64_t{31364841032215649LL},
    int64_t{30506457462301550LL},
    int64_t{9117568659365929LL},
    int64_t{27910141293388150LL},
    int64_t{9052744723079284LL},
    int64_t{33249705771955240LL},
    int64_t{17501064708844641LL},
    int64_t{9052744723081248LL},
    int64_t{27412390016545832LL},
    int64_t{26868156335156332LL},
    int64_t{30790050914775415LL},
    int64_t{9703681694786911LL},
    int64_t{9140675750670624LL},
    int64_t{27338692572901230LL},
    int64_t{32686781549798497LL},
    int64_t{176788759916LL}
  );
}

/// Unpack and parse `xa-air-rt-w1d-aes-ccm-builtins` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_aes_ccm_builtins() {
  return xa_air_rt_w1d_parse7(
    xa_append_fast(
      xa_air_rt_w1d_aes_ccm_builtins_0(),
      xa_append_fast(xa_air_rt_w1d_aes_ccm_builtins_1(), xa_air_rt_w1d_aes_ccm_builtins_2())
    )
  );
}

/// Packed 7-byte ASCII chunk 0 for `xa-air-rt-w1d-ecc-vmul-routine` (in `.text`, zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_ecc_vmul_routine_0() {
  return al_list(
    int64_t{31078196345532968LL},
    int64_t{33600475964252261LL},
    int64_t{15258139492312113LL},
    int64_t{11303117550284639LL},
    int64_t{28183142145161252LL},
    int64_t{33610010523099424LL},
    int64_t{12701735112963104LL},
    int64_t{27347191335493694LL},
    int64_t{31364808069772404LL},
    int64_t{9052710647199079LL},
    int64_t{17237216130918696LL},
    int64_t{11294360341605152LL},
    int64_t{33610009718913060LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{26799724894904180LL},
    int64_t{33052829017861997LL},
    int64_t{28182830075371372LL},
    int64_t{11294361180463392LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{27975309737603447LL},
    int64_t{28182829891677535LL},
    int64_t{9061214409744672LL},
    int64_t{29598991149265012LL},
    int64_t{30153269899173990LL},
    int64_t{33816751962140960LL},
    int64_t{11294696288563761LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{31363978113659504LL},
    int64_t{29378338449486958LL},
    int64_t{9113991001416311LL},
    int64_t{30506375987603810LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31933525894849887LL},
    int64_t{9113991001416306LL},
    int64_t{11664118103744610LL},
    int64_t{11294623291416617LL},
    int64_t{11595588862754109LL},
    int64_t{9062387305162784LL},
    int64_t{30506375987623784LL},
    int64_t{9117603259100524LL},
    int64_t{14973631984857634LL},
    int64_t{29378282363379510LL},
    int64_t{9113991001416311LL},
    int64_t{30506375987603810LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{28254559988311391LL},
    int64_t{9113991001416292LL},
    int64_t{11294360225259618LL},
    int64_t{33610009718913060LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{26799724894904180LL},
    int64_t{9701439368754547LL},
    int64_t{11648365253125152LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{28533856579051380LL},
    int64_t{9678405794489187LL},
    int64_t{9115090462729248LL},
    int64_t{11585730806098225LL},
    int64_t{29682920284366880LL},
    int64_t{26868156335154542LL},
    int64_t{14973631983792503LL},
    int64_t{9045091308625718LL},
    int64_t{28182920281991208LL},
    int64_t{33610010762223728LL},
    int64_t{12701735112963104LL},
    int64_t{27347191335493694LL},
    int64_t{31364808069772404LL},
    int64_t{9052710647199079LL},
    int64_t{29308797528319016LL},
    int64_t{29114459899830391LL},
    int64_t{30518463015952494LL},
    int64_t{9605764845893165LL},
    int64_t{15258139492316274LL},
    int64_t{32474575995366751LL},
    int64_t{28182830075371377LL},
    int64_t{11593389927637104LL},
    int64_t{11586053940062240LL},
    int64_t{9135178209828905LL},
    int64_t{31560877386901544LL},
    int64_t{30518462025593460LL},
    int64_t{11595669213111151LL},
    int64_t{30792291960498473LL},
    int64_t{32481163167232099LL},
    int64_t{17501150830471200LL},
    int64_t{11664036503647344LL},
    int64_t{10177217756803872LL},
    int64_t{9130834856524152LL},
    int64_t{29623237469302824LL},
    int64_t{11667353588741174LL},
    int64_t{11597877124031008LL},
    int64_t{28548172627781664LL},
    int64_t{9115089860700192LL},
    int64_t{30506375987603760LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31933525894849887LL},
    int64_t{32123814668149362LL},
    int64_t{32686492664012912LL},
    int64_t{15894695383148912LL},
    int64_t{32413741995206688LL},
    int64_t{11599986758283880LL},
    int64_t{30510842753611552LL},
    int64_t{17237216131834725LL},
    int64_t{9052485933692704LL},
    int64_t{30510842753594157LL},
    int64_t{17237216131834725LL},
    int64_t{9052490228660000LL},
    int64_t{15540743036285492LL},
    int64_t{28555588824021298LL},
    int64_t{17214093436085612LL},
    int64_t{11595588834893885LL},
    int64_t{16099273349279776LL},
    int64_t{14981061603113268LL},
    int64_t{29598991149246761LL},
    int64_t{11294445989797990LL},
    int64_t{29400013757247073LL},
    int64_t{31069072409436274LL},
    int64_t{11596781609689188LL},
    int64_t{11593388733308969LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{28533856579051380LL},
    int64_t{9689400810103651LL},
    int64_t{9130834727563808LL},
    int64_t{31652879003578465LL},
    int64_t{33816751962138921LL},
    int64_t{11594489200129074LL},
    int64_t{30792291960498473LL},
    int64_t{15315269806813283LL},
    int64_t{9133043679636788LL},
    int64_t{32481163161989220LL},
    int64_t{27910141289575200LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{28254585724298289LL},
    int64_t{27689479982905951LL},
    int64_t{32481163161527925LL},
    int64_t{9052456016294688LL},
    int64_t{31078196345532968LL},
    int64_t{33600475964252261LL},
    int64_t{26849401341174833LL},
    int64_t{30810923764888176LL},
    int64_t{10177251964513397LL},
    int64_t{30153429718415224LL},
    int64_t{9052457328451696LL},
    int64_t{11294360207375917LL},
    int64_t{30997927651734625LL},
    int64_t{11650916469270383LL},
    int64_t{16932618224871456LL},
    int64_t{9130804658382880LL},
    int64_t{13570383502991987LL},
    int64_t{32762612502505776LL},
    int64_t{31560864748808224LL},
    int64_t{30518462025593460LL},
    int64_t{11597881121268591LL},
    int64_t{30506375987603753LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{29659558979989599LL},
    int64_t{9054650592556654LL},
    int64_t{11593466209395315LL},
    int64_t{9138488359283488LL},
    int64_t{29623237469302824LL},
    int64_t{11586037006480438LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{27407956672208756LL},
    int64_t{32199723605844325LL},
    int64_t{9045022706130799LL},
    int64_t{9052503477874804LL},
    int64_t{11585732068340264LL},
    int64_t{9053878660900896LL},
    int64_t{31560821819713576LL},
    int64_t{30518462025593460LL},
    int64_t{14690790150333295LL},
    int64_t{33816751962138932LL},
    int64_t{11294636365652018LL},
    int64_t{15315364513739888LL},
    int64_t{9052719287509044LL},
    int64_t{9054650597208936LL},
    int64_t{14126736390845553LL},
    int64_t{9123075108907316LL},
    int64_t{9123148089797416LL},
    int64_t{31560558732916017LL},
    int64_t{9123075108927536LL},
    int64_t{9054650598240368LL},
    int64_t{11595669213635443LL},
    int64_t{12147543919194144LL},
    int64_t{14696211623932704LL},
    int64_t{11294703977766953LL},
    int64_t{16079710684651563LL},
    int64_t{27975293006260534LL},
    int64_t{29664218666706976LL},
    int64_t{34375308567261472LL},
    int64_t{9054650598059625LL},
    int64_t{13570383507186547LL},
    int64_t{12147542715539497LL},
    int64_t{16098088949347104LL},
    int64_t{11294395842177330LL},
    int64_t{14109385847676971LL},
    int64_t{9062673591907378LL},
    int64_t{9123075108907816LL},
    int64_t{14482905291437362LL},
    int64_t{29664218666706976LL},
    int64_t{32686458707391008LL},
    int64_t{27992604694552628LL},
    int64_t{9052486232121449LL},
    int64_t{32404992050607476LL},
    int64_t{11595678117554531LL},
    int64_t{9054650597667872LL},
    int64_t{14698491027219315LL},
    int64_t{12147543671906345LL},
    int64_t{14694012600677152LL},
    int64_t{9122856183015736LL},
    int64_t{9123075108907816LL},
    int64_t{34179556591024180LL},
    int64_t{27992604694552681LL},
    int64_t{9052494805409897LL},
    int64_t{9054650597208177LL},
    int64_t{14694101570642803LL},
    int64_t{11294666430554153LL},
    int64_t{15235285754519595LL},
    int64_t{9061501065836592LL},
    int64_t{15235255952747304LL},
    int64_t{13643226148319799LL},
    int64_t{9115445855201312LL},
    int64_t{34182855125905464LL},
    int64_t{27711129717841968LL},
    int64_t{29590233862584352LL},
    int64_t{30724891056091424LL},
    int64_t{27620253666340197LL},
    int64_t{14696524061632117LL},
    int64_t{31842348320177709LL},
    int64_t{11597881117585528LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{31630081322868596LL},
    int64_t{9693772849231154LL},
    int64_t{27975293006262816LL},
    int64_t{34182855248146720LL},
    int64_t{31652880182681648LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{9060474569170978LL},
    int64_t{29308792943442289LL},
    int64_t{11294361420832887LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{14973631983792503LL},
    int64_t{13546131169435446LL},
    int64_t{13643226148860960LL},
    int64_t{9138488355091488LL},
    int64_t{27412096730361972LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{26799724894904164LL},
    int64_t{32686496958017647LL},
    int64_t{13919955476291633LL},
    int64_t{11664118108350496LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{31630081322868596LL},
    int64_t{9693772849231154LL},
    int64_t{9139348689662496LL},
    int64_t{29308794351661428LL},
    int64_t{11294361420832887LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{14973631983792503LL},
    int64_t{14390556099567414LL},
    int64_t{13643226148926496LL},
    int64_t{9138488355152672LL},
    int64_t{27412096730361972LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{26799724894904164LL},
    int64_t{32686496958017647LL},
    int64_t{27901415245553715LL},
    int64_t{31652880182681649LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{9062673592360994LL},
    int64_t{29308802941596276LL},
    int64_t{11294361420832887LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{14973631983792503LL},
    int64_t{14109081122856758LL},
    int64_t{9062673592579104LL},
    int64_t{32686794518573684LL},
    int64_t{30506375987603824LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31348408840253535LL},
    int64_t{14201430464275056LL},
    int64_t{9062673592579104LL},
    int64_t{9052762216101736LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{14197303840700255LL},
    int64_t{9045065554933301LL},
    int64_t{14201430486556721LL},
    int64_t{32686794518573344LL},
    int64_t{30506375987603824LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31348408840253535LL},
    int64_t{14764380417696368LL},
    int64_t{13634083639816224LL},
    int64_t{31652880182681720LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{33832454363226146LL},
    int64_t{9064872615834656LL},
    int64_t{9052762216101736LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{14197303840700255LL},
    int64_t{9045065554933301LL},
    int64_t{13638480533135409LL},
    int64_t{32686794518573344LL},
    int64_t{30506375987603824LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31348408840253535LL},
    int64_t{14482905440985712LL},
    int64_t{9063773104206880LL},
    int64_t{9052762216101736LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{14197303840700255LL},
    int64_t{9045065554933301LL},
    int64_t{14482905463267378LL},
    int64_t{9138488355288096LL},
    int64_t{27412096730361972LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{26799724894904164LL},
    int64_t{31560597051175023LL},
    int64_t{32686502662142256LL},
    int64_t{31652880182681651LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{9063773104185378LL},
    int64_t{33832454367752304LL},
    int64_t{11664118108350496LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{31630081322868596LL},
    int64_t{9693772849231154LL},
    int64_t{32686502662123552LL},
    int64_t{33610009740058674LL},
    int64_t{27910141293655072LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{15258139492312113LL},
    int64_t{9063412364504927LL},
    int64_t{9063773108777584LL},
    int64_t{9138488359858288LL},
    int64_t{29404411799892084LL},
    int64_t{9073342294617193LL},
    int64_t{11294360443363433LL},
    int64_t{33900314846853156LL},
    int64_t{17214093201582112LL},
    int64_t{9052490228637757LL},
    int64_t{9054650598174832LL},
    int64_t{29400013757576305LL},
    int64_t{9122786172215404LL},
    int64_t{11585731023612209LL},
    int64_t{9054650598256672LL},
    int64_t{9052494837610608LL},
    int64_t{31842042097199473LL},
    int64_t{30514141288491380LL},
    int64_t{9052456233232672LL},
    int64_t{9054650597210481LL},
    int64_t{9052494837606769LL},
    int64_t{29308767306803560LL},
    int64_t{30514141288491379LL},
    int64_t{13827909742307360LL},
    int64_t{9052456016486441LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{14197303840700255LL},
    int64_t{9045065554933301LL},
    int64_t{14197033345228851LL},
    int64_t{33610010897424504LL},
    int64_t{27910141293655072LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{15258139492312113LL},
    int64_t{9061213341249375LL},
    int64_t{13827910949417076LL},
    int64_t{11664118108350496LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{31630081322868596LL},
    int64_t{9693772849231154LL},
    int64_t{31560594165346336LL},
    int64_t{33610009689727096LL},
    int64_t{27910141293655072LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{15258139492312113LL},
    int64_t{9060113829621599LL},
    int64_t{33832454367752816LL},
    int64_t{9138488355091488LL},
    int64_t{27412096730361972LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{26799724894904164LL},
    int64_t{32686501252984943LL},
    int64_t{32686797912809522LL},
    int64_t{31652880182681649LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{9064872615813154LL},
    int64_t{9140721742852720LL},
    int64_t{9052762216101736LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{14197303840700255LL},
    int64_t{9045065554933301LL},
    int64_t{34181755786502192LL},
    int64_t{9138488355222560LL},
    int64_t{28826068683681908LL},
    int64_t{13827909743290400LL},
    int64_t{30506375987603765LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31348408840253535LL},
    int64_t{14197032384209520LL},
    int64_t{32686802207776889LL},
    int64_t{31652880182681650LL}
  );
}

/// Packed 7-byte ASCII chunk 1 for `xa-air-rt-w1d-ecc-vmul-routine` (in `.text`, zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_ecc_vmul_routine_1() {
  return al_list(
    int64_t{30506375987603753LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31348408840253535LL},
    int64_t{15045855377629808LL},
    int64_t{29308792943703072LL},
    int64_t{11294361420832887LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{14973631983792503LL},
    int64_t{14390556099567414LL},
    int64_t{9065972127593504LL},
    int64_t{32686794518573428LL},
    int64_t{30506375987603824LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31348408840253535LL},
    int64_t{29679255665255024LL},
    int64_t{33832454363378720LL},
    int64_t{11664118108350496LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{31630081322868596LL},
    int64_t{9693772849231154LL},
    int64_t{32686511252058912LL},
    int64_t{33610010645831729LL},
    int64_t{27910141293655072LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{15258139492312113LL},
    int64_t{9060113829621599LL},
    int64_t{32686506957092212LL},
    int64_t{31652880182681653LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{29688399333105698LL},
    int64_t{9063773104337952LL},
    int64_t{9052762216101736LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{14197303840700255LL},
    int64_t{9045065554933301LL},
    int64_t{9116477743046704LL},
    int64_t{29669360870318458LL},
    int64_t{11664118108350496LL},
    int64_t{14410715396317225LL},
    int64_t{9052456149346592LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{14197303840700255LL},
    int64_t{9700365794489909LL},
    int64_t{34375640189336096LL},
    int64_t{9138488358429537LL},
    int64_t{28555588823249012LL},
    int64_t{14972189038092660LL},
    int64_t{30515194881384489LL},
    int64_t{29590319962529893LL},
    int64_t{33816751962140960LL},
    int64_t{11294636310536248LL},
    int64_t{11294636365652011LL},
    int64_t{15235284630005875LL},
    int64_t{9123169564633385LL},
    int64_t{14390861053831976LL},
    int64_t{27412096730343730LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{26799724894904164LL},
    int64_t{32686492663050351LL},
    int64_t{9137415842832432LL},
    int64_t{31652880182681649LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{9061574080733218LL},
    int64_t{33335446551408756LL},
    int64_t{11664118108350496LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{31630081322868596LL},
    int64_t{9693772849231154LL},
    int64_t{31842309609893920LL},
    int64_t{33610009689727081LL},
    int64_t{27910141293655072LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{15258139492312113LL},
    int64_t{9060113829621599LL},
    int64_t{29688399336667505LL},
    int64_t{9138488355157024LL},
    int64_t{28826068683681908LL},
    int64_t{13827909743421472LL},
    int64_t{30518463015952425LL},
    int64_t{9605764845893165LL},
    int64_t{26850286406431858LL},
    int64_t{31647652113625712LL},
    int64_t{31078220685123618LL},
    int64_t{9137415842832502LL},
    int64_t{9123143643835176LL},
    int64_t{12710493674828584LL},
    int64_t{14953535055620384LL},
    int64_t{32686794518571305LL},
    int64_t{10177217756211568LL},
    int64_t{13827909742768760LL},
    int64_t{32762612502505769LL},
    int64_t{31560841998901290LL},
    int64_t{14696524061635188LL},
    int64_t{30153498459913773LL},
    int64_t{9136014453451120LL},
    int64_t{15315269806355568LL},
    int64_t{9133043679636788LL},
    int64_t{10177217756227957LL},
    int64_t{11294391396217464LL},
    int64_t{15315236586352492LL},
    int64_t{9052485933801524LL},
    int64_t{27425583061283179LL},
    int64_t{30153231131287652LL},
    int64_t{9062634937202720LL},
    int64_t{29590488058129448LL},
    int64_t{15253664048362550LL},
    int64_t{30443416251473961LL},
    int64_t{14696523931869551LL},
    int64_t{9052503410764576LL},
    int64_t{27425583061283947LL},
    int64_t{30153231131287652LL},
    int64_t{13641778895926048LL},
    int64_t{13628585985124384LL},
    int64_t{30153472488974368LL},
    int64_t{9052456167481393LL},
    int64_t{9133020994875767LL},
    int64_t{13910060961395496LL},
    int64_t{32413740916945184LL},
    int64_t{14672099706694760LL},
    int64_t{9062686476806448LL},
    int64_t{29400013758164776LL},
    int64_t{14691812655177842LL},
    int64_t{9126395119149097LL},
    int64_t{11585795381015403LL},
    int64_t{32210365474633504LL},
    int64_t{30153498258778144LL},
    int64_t{11294360443494451LL},
    int64_t{9064833964861555LL},
    int64_t{9052456015705649LL},
    int64_t{9135980417655848LL},
    int64_t{11294674931687472LL},
    int64_t{9060487458351219LL},
    int64_t{30514141288474929LL},
    int64_t{11596781606500128LL},
    int64_t{32210365474938921LL},
    int64_t{33531197979306016LL},
    int64_t{32413740916875313LL},
    int64_t{15235049861442664LL},
    int64_t{9066783875606835LL},
    int64_t{29400013758164776LL},
    int64_t{11594488400519282LL},
    int64_t{33531172209502240LL},
    int64_t{9052456184324147LL},
    int64_t{32202991148741682LL},
    int64_t{11585765015516960LL},
    int64_t{28555886338058272LL},
    int64_t{12723782249095284LL},
    int64_t{13645078659887166LL},
    int64_t{14129962174916969LL},
    int64_t{27986305084825641LL},
    int64_t{14696524061636976LL},
    int64_t{32405298273599021LL},
    int64_t{9119853598222690LL},
    int64_t{28548991753466934LL},
    int64_t{29598992496092013LL},
    int64_t{32216172773323830LL},
    int64_t{9115445855201312LL},
    int64_t{29598991149249590LL},
    int64_t{32216172773323830LL},
    int64_t{14129962058605344LL},
    int64_t{9070387420209193LL},
    int64_t{9052486281226792LL},
    int64_t{9118715554068264LL},
    int64_t{13827914038328872LL},
    int64_t{9069287908581417LL},
    int64_t{11866068878975528LL},
    int64_t{33530883585632800LL},
    int64_t{9132992188915817LL},
    int64_t{9052511704213858LL},
    int64_t{28268861235162978LL},
    int64_t{14414736832160288LL},
    int64_t{30443417258172457LL},
    int64_t{14696523931869551LL},
    int64_t{30514141288494368LL},
    int64_t{11585773608990496LL},
    int64_t{31069072408606240LL},
    int64_t{11294623291416676LL},
    int64_t{14953836525403452LL},
    int64_t{32202991148738873LL},
    int64_t{11662941286788128LL},
    int64_t{32413742145677344LL},
    int64_t{27620210645168744LL},
    int64_t{30514141288474991LL},
    int64_t{9117568898705440LL},
    int64_t{11294686491981417LL},
    int64_t{9054650597402739LL},
    int64_t{14390585102199159LL},
    int64_t{15235027061188905LL},
    int64_t{11585731984236596LL},
    int64_t{30997608729354281LL},
    int64_t{32210709204985701LL},
    int64_t{33249723002595360LL},
    int64_t{11594488245133418LL},
    int64_t{27347192664844576LL},
    int64_t{32210709204984942LL},
    int64_t{9056849620530720LL},
    int64_t{11585998105223216LL},
    int64_t{11294360225526048LL},
    int64_t{33610009718913060LL},
    int64_t{31075975797155872LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{26799724894904180LL},
    int64_t{9701439369405028LL},
    int64_t{9052507408069408LL},
    int64_t{33263990949897000LL},
    int64_t{32776588196342127LL},
    int64_t{31362879360034143LL},
    int64_t{33610281346493295LL},
    int64_t{31842309598421026LL},
    int64_t{15253663092074868LL},
    int64_t{11294361554020640LL},
    int64_t{31373659879530851LL},
    int64_t{26868156335154281LL},
    int64_t{27423328439710320LL},
    int64_t{9045095502275684LL},
    int64_t{9123130909942387LL},
    int64_t{31653235205301614LL},
    int64_t{31369548449982761LL},
    int64_t{30506375987621479LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{14197303827195231LL},
    int64_t{26859292634068533LL},
    int64_t{9115445854631795LL},
    int64_t{30506375987603765LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{31362879360034143LL},
    int64_t{31842004656024431LL},
    int64_t{9123148089813360LL},
    int64_t{28263084740124728LL},
    int64_t{30506375987603832LL},
    int64_t{9117603259100524LL},
    int64_t{28201886443401762LL},
    int64_t{14197303827195231LL},
    int64_t{28257867280627253LL},
    int64_t{27711129572045663LL},
    int64_t{28550058134761760LL},
    int64_t{11586037011914855LL},
    int64_t{14205845522884905LL},
    int64_t{11585765019099188LL},
    int64_t{9069287908581417LL},
    int64_t{31069072404805160LL},
    int64_t{28254628854898788LL},
    int64_t{9135980430125344LL},
    int64_t{9052490542623024LL},
    int64_t{33821115921425774LL},
    int64_t{32202991148757615LL},
    int64_t{9052503109826080LL},
    int64_t{13643171537889585LL},
    int64_t{11294614789105696LL},
    int64_t{9060483163385720LL},
    int64_t{28550057173200168LL},
    int64_t{14972187964944487LL},
    int64_t{13924370546174249LL},
    int64_t{31569317298970674LL},
    int64_t{27910142450691954LL},
    int64_t{29677425913523297LL},
    int64_t{31630151127277668LL},
    int64_t{30507480718390578LL},
    int64_t{27711129572042847LL},
    int64_t{27412096730346784LL},
    int64_t{28263425116040300LL},
    int64_t{27977483344290336LL},
    int64_t{33050698630061923LL},
    int64_t{11294331472732016LL},
    int64_t{16098088832933931LL},
    int64_t{9123148089796914LL},
    int64_t{28263084740124722LL},
    int64_t{27412096730345592LL},
    int64_t{28263425116040300LL},
    int64_t{14197304113373728LL},
    int64_t{26848379373827637LL},
    int64_t{29688386447112040LL},
    int64_t{12147543667407392LL},
    int64_t{14691889662030624LL},
    int64_t{32211464985585961LL},
    int64_t{27412096734881647LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{31630077865582436LL},
    int64_t{30507480718390578LL},
    int64_t{27711129572045663LL},
    int64_t{27412096730346784LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{30504177958739812LL},
    int64_t{9045065656397679LL},
    int64_t{13827881069194024LL},
    int64_t{29682901774316089LL},
    int64_t{29590289679136800LL},
    int64_t{27910141289461860LL},
    int64_t{29677425913523297LL},
    int64_t{33600475964252260LL},
    int64_t{26849401341174833LL},
    int64_t{34179556476876147LL},
    int64_t{11294635225391209LL},
    int64_t{14128863507587115LL},
    int64_t{11585730939726132LL},
    int64_t{12785586698135584LL},
    int64_t{32125669863944054LL},
    int64_t{28533856579051380LL},
    int64_t{33336562861171555LL},
    int64_t{27711129717841954LL},
    int64_t{30997608779624992LL},
    int64_t{12710492730583417LL},
    int64_t{13624484219072544LL},
    int64_t{30792291960498473LL},
    int64_t{15315269806813283LL},
    int64_t{9133043679636788LL},
    int64_t{14109356045904680LL},
    int64_t{29598991149250101LL},
    int64_t{32216172773323830LL},
    int64_t{14129962058605344LL},
    int64_t{27412096730343721LL},
    int64_t{28263425116040300LL},
    int64_t{13923525718057504LL},
    int64_t{26850492262997860LL},
    int64_t{33040734306329978LL},
    int64_t{9119853598220902LL},
    int64_t{11585730991370546LL}
  );
}

/// Unpack and parse `xa-air-rt-w1d-ecc-vmul-routine` from `.text` 56-bit word chunks (zero `.data`/`.bss`).
// local
[[nodiscard]] AlVal xa_air_rt_w1d_ecc_vmul_routine() {
  return xa_air_rt_w1d_parse7(xa_append_fast(xa_air_rt_w1d_ecc_vmul_routine_0(), xa_air_rt_w1d_ecc_vmul_routine_1()));
}

/// Target stubs for the AES ECB/CBC-MAC/CTR, fast cache-HIT GCM, and SIMD ChaCha20 leaves (`a64-p` selects `a64-aead-hw`).
[[nodiscard]] AlVal xa_air_rt_w1d_aes_blk_stubs(auto a64_p) {
  if (al_truthy(a64_p)) {
    return sexp(
      sexp(
        al_sym("routine"),
        "rt_aead_aes_ecb_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(
          al_sym("attrs"),
          al_sym("noguard"),
          al_sym("no-tc"),
          al_sym("noinline"),
          al_sym("a64-aead-hw")
        ),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes256_ecb_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(
          al_sym("attrs"),
          al_sym("noguard"),
          al_sym("no-tc"),
          al_sym("noinline"),
          al_sym("a64-aead-hw")
        ),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes128_gcm_fast_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes256_gcm_fast_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes128_cbcmac_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(
          al_sym("attrs"),
          al_sym("noguard"),
          al_sym("no-tc"),
          al_sym("noinline"),
          al_sym("a64-aead-hw")
        ),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes128_ctr_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(
          al_sym("attrs"),
          al_sym("noguard"),
          al_sym("no-tc"),
          al_sym("noinline"),
          al_sym("a64-aead-hw")
        ),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_chacha20_block_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(
          al_sym("attrs"),
          al_sym("noguard"),
          al_sym("no-tc"),
          al_sym("noinline"),
          al_sym("a64-aead-hw")
        ),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_chacha20_xor_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(
          al_sym("attrs"),
          al_sym("noguard"),
          al_sym("no-tc"),
          al_sym("noinline"),
          al_sym("a64-aead-hw")
        ),
        sexp(al_sym("ret"), int64_t{0})
      )
    );
  } else {
    return sexp(
      sexp(
        al_sym("routine"),
        "rt_aead_aes_ecb_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes256_ecb_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes128_gcm_fast_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes256_gcm_fast_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes128_cbcmac_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_aes128_ctr_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_chacha20_block_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      ),
      sexp(
        al_sym("routine"),
        "rt_aead_chacha20_xor_hw",
        sexp(sexp(al_sym("ctx"), al_sym("i64"))),
        al_sym("->"),
        sexp(al_sym("i64")),
        sexp(al_sym("attrs"), al_sym("noguard"), al_sym("no-tc")),
        sexp(al_sym("ret"), int64_t{0})
      )
    );
  }
}

/// Unexpanded compact SHA-1, HMAC-SHA1, and AES block-mode routine list.
// local
[[nodiscard]] AlVal xa_air_rt_w1d_sha1_raw() {
  return al_cons(xa_air_rt_w1d_sha1_compress_routine(), xa_append_fast(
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
  ));
}

/// Complete SHA-1, HMAC-SHA1, and AES block-mode routine list merged into `xa-air-rt-w1d-routines` (eagerly expanded).
[[nodiscard]] AlVal xa_air_rt_w1d_sha1_routines() {
  return xa_air_rt_w1n_expand_list(
    xa_air_rt_w1d_sha1_raw(),
    nullptr,
    xa_air_rt_w1n_stmpl(),
    nullptr
  );
}

/// Lazy SHA-1, HMAC-SHA1, and AES block-mode routine list merged into `xa-air-rt-w1d-routines-lazy` (expanded on demand).
[[nodiscard]] AlVal xa_air_rt_w1d_sha1_routines_lazy() {
  return xa_air_rt_w1n_lazy_list(xa_air_rt_w1d_sha1_raw(), al_sym("w2p"), nullptr, nullptr);
}

