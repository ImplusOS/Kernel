#include "AIC8800_P256.h"

#define LIMBS     4u
#define BITS      256u
#define SIGN_BIT  63u

typedef unsigned __int128 wide_t;

typedef struct {
    uint64_t v[LIMBS];
} number_t;

typedef struct {
    number_t x, y, z;
} point_t;

static const number_t g_prime = {{
    0xffffffffffffffffull, 0x00000000ffffffffull, 0x0000000000000000ull, 0xffffffff00000001ull}};
static const number_t g_order = {{
    0xf3b9cac2fc632551ull, 0xbce6faada7179e84ull, 0xffffffffffffffffull, 0xffffffff00000000ull}};
static const number_t g_order_less_one = {{
    0xf3b9cac2fc632550ull, 0xbce6faada7179e84ull, 0xffffffffffffffffull, 0xffffffff00000000ull}};
static const number_t g_to_field = {{
    0x0000000000000003ull, 0xfffffffbffffffffull, 0xfffffffffffffffeull, 0x00000004fffffffdull}};
static const number_t g_one = {{
    0x0000000000000001ull, 0xffffffff00000000ull, 0xffffffffffffffffull, 0x00000000fffffffeull}};
static const number_t g_curve_a = {{
    0xfffffffffffffffcull, 0x00000003ffffffffull, 0x0000000000000000ull, 0xfffffffc00000004ull}};
static const number_t g_curve_b = {{
    0xd89cdf6229c4bddfull, 0xacf005cd78843090ull, 0xe5a220abf7212ed6ull, 0xdc30061d04874834ull}};
static const number_t g_map_z = {{
    0xfffffffffffffff5ull, 0x0000000affffffffull, 0x0000000000000000ull, 0xfffffff50000000bull}};
static const number_t g_minus_b_over_a = {{
    0x9d899fcb6341949full, 0x8efaac9a7d816585ull, 0xa1e0b58ea7b5ba47ull, 0xf410020901826d67ull}};
static const number_t g_b_over_za = {{
    0x5c8dc32df0535ba9ull, 0xc17f77a98c8cf08dull, 0x7696788e43f892a0ull, 0x9868003399c03e24ull}};
static const number_t g_inverse_power = {{
    0xfffffffffffffffdull, 0x00000000ffffffffull, 0x0000000000000000ull, 0xffffffff00000001ull}};
static const number_t g_root_power = {{
    0x0000000000000000ull, 0x0000000040000000ull, 0x4000000000000000ull, 0x3fffffffc0000000ull}};
static const number_t g_square_power = {{
    0xffffffffffffffffull, 0x000000007fffffffull, 0x8000000000000000ull, 0x7fffffff80000000ull}};

static uint64_t mask_if_zero(uint64_t value)
{
    return ((value | (0u - value)) >> SIGN_BIT) - 1u;
}

static uint64_t is_zero(const number_t *a)
{
    return mask_if_zero(a->v[0] | a->v[1] | a->v[2] | a->v[3]);
}

static uint64_t is_equal(const number_t *a, const number_t *b)
{
    uint64_t difference = 0u;
    for (uint32_t i = 0u; i < LIMBS; ++i) difference |= a->v[i] ^ b->v[i];
    return mask_if_zero(difference);
}

static void choose(number_t *out, uint64_t mask, const number_t *yes, const number_t *no)
{
    for (uint32_t i = 0u; i < LIMBS; ++i) {
        out->v[i] = (yes->v[i] & mask) | (no->v[i] & ~mask);
    }
}

static uint64_t add_raw(number_t *out, const number_t *a, const number_t *b)
{
    uint64_t carry = 0u;
    for (uint32_t i = 0u; i < LIMBS; ++i) {
        const wide_t sum = (wide_t)a->v[i] + b->v[i] + carry;
        out->v[i] = (uint64_t)sum;
        carry = (uint64_t)(sum >> 64);
    }
    return carry;
}

static uint64_t subtract_raw(number_t *out, const number_t *a, const number_t *b)
{
    uint64_t borrow = 0u;
    for (uint32_t i = 0u; i < LIMBS; ++i) {
        const wide_t difference = (wide_t)a->v[i] - b->v[i] - borrow;
        out->v[i] = (uint64_t)difference;
        borrow = (uint64_t)(difference >> 64) & 1u;
    }
    return borrow;
}

static void add_modulo(number_t *out, const number_t *a, const number_t *b,
                       const number_t *modulus)
{
    number_t sum, less;
    const uint64_t carry = add_raw(&sum, a, b);
    const uint64_t borrow = subtract_raw(&less, &sum, modulus);
    choose(out, 0u - (carry | (borrow ^ 1u)), &less, &sum);
}

static void add(number_t *out, const number_t *a, const number_t *b)
{
    add_modulo(out, a, b, &g_prime);
}

static void subtract(number_t *out, const number_t *a, const number_t *b)
{
    number_t difference, more;
    const uint64_t borrow = subtract_raw(&difference, a, b);
    (void)add_raw(&more, &difference, &g_prime);
    choose(out, 0u - borrow, &more, &difference);
}

static void multiply(number_t *out, const number_t *a, const number_t *b)
{
    uint64_t t[LIMBS + 2u] = {0u};
    for (uint32_t i = 0u; i < LIMBS; ++i) {
        uint64_t carry = 0u;
        for (uint32_t j = 0u; j < LIMBS; ++j) {
            const wide_t part = (wide_t)a->v[j] * b->v[i] + t[j] + carry;
            t[j] = (uint64_t)part;
            carry = (uint64_t)(part >> 64);
        }
        wide_t top = (wide_t)t[LIMBS] + carry;
        t[LIMBS] = (uint64_t)top;
        t[LIMBS + 1u] = (uint64_t)(top >> 64);

        const uint64_t factor = t[0];
        carry = (uint64_t)(((wide_t)factor * g_prime.v[0] + t[0]) >> 64);
        for (uint32_t j = 1u; j < LIMBS; ++j) {
            const wide_t part = (wide_t)factor * g_prime.v[j] + t[j] + carry;
            t[j - 1u] = (uint64_t)part;
            carry = (uint64_t)(part >> 64);
        }
        top = (wide_t)t[LIMBS] + carry;
        t[LIMBS - 1u] = (uint64_t)top;
        t[LIMBS] = t[LIMBS + 1u] + (uint64_t)(top >> 64);
    }
    const number_t whole = {{t[0], t[1], t[2], t[3]}};
    number_t less;
    const uint64_t borrow = subtract_raw(&less, &whole, &g_prime);
    choose(out, 0u - (t[LIMBS] | (borrow ^ 1u)), &less, &whole);
}

static void raise(number_t *out, const number_t *base, const number_t *power)
{
    number_t result = g_one;
    for (uint32_t bit = BITS; bit-- > 0u;) {
        multiply(&result, &result, &result);
        if (((power->v[bit / 64u] >> (bit % 64u)) & 1u) != 0u) {
            multiply(&result, &result, base);
        }
    }
    *out = result;
}

static void to_field(number_t *out, const number_t *plain)
{
    multiply(out, plain, &g_to_field);
}

static void from_field(number_t *out, const number_t *a)
{
    const number_t one = {{1u, 0u, 0u, 0u}};
    multiply(out, a, &one);
}

static void load(number_t *out, const uint8_t bytes[AIC_P256_NUMBER])
{
    for (uint32_t i = 0u; i < LIMBS; ++i) {
        uint64_t limb = 0u;
        for (uint32_t j = 0u; j < 8u; ++j) limb = (limb << 8) | bytes[(LIMBS - 1u - i) * 8u + j];
        out->v[i] = limb;
    }
}

static void store(uint8_t bytes[AIC_P256_NUMBER], const number_t *a)
{
    for (uint32_t i = 0u; i < AIC_P256_NUMBER; ++i) {
        const uint32_t from_low = AIC_P256_NUMBER - 1u - i;
        bytes[i] = (uint8_t)(a->v[from_low / 8u] >> ((from_low % 8u) * 8u));
    }
}

static void reduce(number_t *out, const uint8_t *bytes, uint32_t length, const number_t *modulus)
{
    number_t value = {{0u, 0u, 0u, 0u}};
    for (uint32_t i = 0u; i < length * 8u; ++i) {
        const number_t bit = {{(uint64_t)(bytes[i / 8u] >> (7u - i % 8u)) & 1u, 0u, 0u, 0u}};
        add_modulo(&value, &value, &value, modulus);
        add_modulo(&value, &value, &bit, modulus);
    }
    *out = value;
}

static uint64_t is_below(const number_t *a, const number_t *limit)
{
    number_t unused;
    return 0u - subtract_raw(&unused, a, limit);
}

static void curve_value(number_t *out, const number_t *x)
{
    number_t value;
    multiply(&value, x, x);
    add(&value, &value, &g_curve_a);
    multiply(&value, &value, x);
    add(out, &value, &g_curve_b);
}

static uint64_t has_root(const number_t *a)
{
    number_t symbol;
    raise(&symbol, a, &g_square_power);
    return is_equal(&symbol, &g_one) | is_zero(a);
}

static void root_with_parity(number_t *out, const number_t *square, uint64_t odd)
{
    static const number_t zero = {{0u, 0u, 0u, 0u}};
    number_t root, other, plain;
    raise(&root, square, &g_root_power);
    subtract(&other, &zero, &root);
    from_field(&plain, &root);
    choose(out, mask_if_zero((plain.v[0] ^ odd) & 1u), &root, &other);
}

static void store_affine(uint8_t out[AIC_P256_POINT], const number_t *x, const number_t *y)
{
    number_t plain;
    from_field(&plain, x);
    store(out, &plain);
    from_field(&plain, y);
    store(out + AIC_P256_NUMBER, &plain);
}

static bool load_point(point_t *out, const uint8_t bytes[AIC_P256_POINT])
{
    number_t x, y, left, right;
    load(&x, bytes);
    load(&y, bytes + AIC_P256_NUMBER);
    const uint64_t in_range = is_below(&x, &g_prime) & is_below(&y, &g_prime);
    to_field(&out->x, &x);
    to_field(&out->y, &y);
    out->z = g_one;
    multiply(&left, &out->y, &out->y);
    curve_value(&right, &out->x);
    return (in_range & is_equal(&left, &right)) != 0u;
}

static bool store_point(uint8_t out[AIC_P256_POINT], const point_t *point)
{
    number_t inverse, x, y;
    raise(&inverse, &point->z, &g_inverse_power);
    multiply(&x, &point->x, &inverse);
    multiply(&y, &point->y, &inverse);
    store_affine(out, &x, &y);
    return is_zero(&point->z) == 0u;
}

static void add_points(point_t *out, const point_t *p, const point_t *q)
{
    number_t t0, t1, t2, t3, t4, x, y, z;
    multiply(&t0, &p->x, &q->x);
    multiply(&t1, &p->y, &q->y);
    multiply(&t2, &p->z, &q->z);
    add(&t3, &p->x, &p->y);
    add(&t4, &q->x, &q->y);
    multiply(&t3, &t3, &t4);
    add(&t4, &t0, &t1);
    subtract(&t3, &t3, &t4);
    add(&t4, &p->y, &p->z);
    add(&x, &q->y, &q->z);
    multiply(&t4, &t4, &x);
    add(&x, &t1, &t2);
    subtract(&t4, &t4, &x);
    add(&x, &p->x, &p->z);
    add(&y, &q->x, &q->z);
    multiply(&x, &x, &y);
    add(&y, &t0, &t2);
    subtract(&y, &x, &y);
    multiply(&z, &g_curve_b, &t2);
    subtract(&x, &y, &z);
    add(&z, &x, &x);
    add(&x, &x, &z);
    subtract(&z, &t1, &x);
    add(&x, &t1, &x);
    multiply(&y, &g_curve_b, &y);
    add(&t1, &t2, &t2);
    add(&t2, &t1, &t2);
    subtract(&y, &y, &t2);
    subtract(&y, &y, &t0);
    add(&t1, &y, &y);
    add(&y, &t1, &y);
    add(&t1, &t0, &t0);
    add(&t0, &t1, &t0);
    subtract(&t0, &t0, &t2);
    multiply(&t1, &t4, &y);
    multiply(&t2, &t0, &y);
    multiply(&y, &x, &z);
    add(&y, &y, &t2);
    multiply(&x, &t3, &x);
    subtract(&x, &x, &t1);
    multiply(&z, &t4, &z);
    multiply(&t1, &t3, &t0);
    add(&z, &z, &t1);
    out->x = x;
    out->y = y;
    out->z = z;
}

bool aic_p256_scalar_is_usable(const uint8_t scalar[AIC_P256_NUMBER])
{
    static const number_t one = {{1u, 0u, 0u, 0u}};
    number_t value;
    load(&value, scalar);
    return (is_below(&value, &g_order) & ~is_zero(&value) & ~is_equal(&value, &one)) != 0u;
}

void aic_p256_scalar_add(const uint8_t a[AIC_P256_NUMBER], const uint8_t b[AIC_P256_NUMBER],
                         uint8_t out[AIC_P256_NUMBER])
{
    number_t first, second;
    load(&first, a);
    load(&second, b);
    add_modulo(&first, &first, &second, &g_order);
    store(out, &first);
}

void aic_p256_scalar_from_hash(const uint8_t hash[AIC_P256_NUMBER], uint8_t out[AIC_P256_NUMBER])
{
    static const number_t one = {{1u, 0u, 0u, 0u}};
    number_t value;
    reduce(&value, hash, AIC_P256_NUMBER, &g_order_less_one);
    (void)add_raw(&value, &value, &one);
    store(out, &value);
}

uint64_t aic_p256_x_is_on_curve(const uint8_t x[AIC_P256_NUMBER])
{
    number_t plain, value;
    load(&plain, x);
    const uint64_t in_range = is_below(&plain, &g_prime);
    to_field(&value, &plain);
    curve_value(&value, &value);
    return in_range & has_root(&value);
}

void aic_p256_point_from_x(const uint8_t x[AIC_P256_NUMBER], uint8_t odd,
                           uint8_t out[AIC_P256_POINT])
{
    number_t plain, value, y;
    load(&plain, x);
    to_field(&plain, &plain);
    curve_value(&value, &plain);
    root_with_parity(&y, &value, odd);
    store_affine(out, &plain, &y);
}

void aic_p256_point_from_hash(const uint8_t hash[AIC_P256_WIDE], uint8_t out[AIC_P256_POINT])
{
    number_t plain, u, zuu, m, t, x1, x2, value1, value2, y;
    reduce(&plain, hash, AIC_P256_WIDE, &g_prime);
    to_field(&u, &plain);
    multiply(&zuu, &u, &u);
    multiply(&zuu, &zuu, &g_map_z);
    multiply(&m, &zuu, &zuu);
    add(&m, &m, &zuu);
    raise(&t, &m, &g_inverse_power);
    add(&t, &t, &g_one);
    multiply(&x1, &t, &g_minus_b_over_a);
    choose(&x1, is_zero(&m), &g_b_over_za, &x1);
    curve_value(&value1, &x1);
    multiply(&x2, &zuu, &x1);
    curve_value(&value2, &x2);
    const uint64_t first = has_root(&value1);
    choose(&x1, first, &x1, &x2);
    choose(&value1, first, &value1, &value2);
    root_with_parity(&y, &value1, plain.v[0]);
    store_affine(out, &x1, &y);
}

bool aic_p256_point_is_valid(const uint8_t point[AIC_P256_POINT])
{
    point_t unused;
    return load_point(&unused, point);
}

void aic_p256_negate(uint8_t point[AIC_P256_POINT])
{
    number_t y;
    load(&y, point + AIC_P256_NUMBER);
    (void)subtract_raw(&y, &g_prime, &y);
    store(point + AIC_P256_NUMBER, &y);
}

bool aic_p256_add(const uint8_t a[AIC_P256_POINT], const uint8_t b[AIC_P256_POINT],
                  uint8_t out[AIC_P256_POINT])
{
    point_t first, second;
    const bool good = load_point(&first, a) && load_point(&second, b);
    if (!good) return false;
    add_points(&first, &first, &second);
    return store_point(out, &first);
}

bool aic_p256_multiply(const uint8_t scalar[AIC_P256_NUMBER],
                       const uint8_t point[AIC_P256_POINT], uint8_t out[AIC_P256_POINT])
{
    point_t base, sum, result = {{{0u, 0u, 0u, 0u}}, g_one, {{0u, 0u, 0u, 0u}}};
    number_t k;
    if (!load_point(&base, point)) return false;
    load(&k, scalar);
    for (uint32_t bit = BITS; bit-- > 0u;) {
        add_points(&result, &result, &result);
        add_points(&sum, &result, &base);
        const uint64_t take = 0u - ((k.v[bit / 64u] >> (bit % 64u)) & 1u);
        choose(&result.x, take, &sum.x, &result.x);
        choose(&result.y, take, &sum.y, &result.y);
        choose(&result.z, take, &sum.z, &result.z);
    }
    return store_point(out, &result);
}
