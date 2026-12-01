/// Computes BLAKE2 hashes of arbitrary data using a native implementation.
/// Standards: IETF RFC 7693
/// License: $(LINK2 https://www.boost.org/LICENSE_1_0.txt, Boost License 1.0)
/// Authors: $(LINK2 https://github.com/dd86k, dd86k)
module blake2d;

// NOTE: The Phobos Digest API have no support for keyed hashes.

/// Version string of blake2-d that can be used for printing purposes.
public enum BLAKE2D_VERSION_STRING = "0.5.1";

private import std.digest;
private import core.bitop : bswap, ror;

// NOTE: LLVM tunes x86-64-v2 for Sandy Bridge, where SHLD is used for rotates.
// SHLD is slow on AMD Zen and halves compress throughput.
version (LDC)
{
    version (X86_64) version = LDC_X86;
    else version (X86) version = LDC_X86;
}
version (LDC_X86)
{
    private import ldc.attributes : target;
    /// Function attribute keeping rotates as ROL/ROR.
    private enum PLAIN_ROTATE = target("no-fast-shld-rotate");
}
else
{
    private import std.meta : AliasSeq;
    /// No-op function attribute.
    private alias PLAIN_ROTATE = AliasSeq!();
}

// Private status flags for enforcing behavior
private enum
{
    /// Has data or key, used in key function only.
    STATUS_HASDATA = 1,
}

// "For BLAKE2b, the two extra permutations for rounds 10 and 11 are
// SIGMA[10..11] = SIGMA[0..1]."
/// Sigma scheduling. A manifest constant: only read at compile time (the
/// round loop is unrolled), and it keeps GDC from emitting the array into
/// every object that instantiates the template, which breaks linking.
private enum ubyte[16][12] SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,],
];

/// BLAKE2b IVs. Manifest constant, see SIGMA.
private enum ulong[8] B2B_IV = [
    0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL,
    0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
    0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL,
    0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL
];

/// BLAKE2s IVs. Manifest constant, see SIGMA.
private enum uint[8] B2S_IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];

/// Template API alias for BLAKE2b-512.
public alias BLAKE2b512 = BLAKE2b!();
/// Alias to BLAKE2b512.
/// 
/// This is the recommended alias to use for most cases.
public alias BLAKE2 = BLAKE2b512;
/// Template API alias for BLAKE2s-256.
public alias BLAKE2s256 = BLAKE2s!();

/// BLAKE2b structure template.
///
/// Use this if you wish to set a custom digest size or bake a key in at
/// compile-time. It is recommended to use the BLAKE2b512 alias over this.
///
/// Params:
///     digestSize = Output digest size in bits. Optional.
///     initKey = Optional compile-time key (at most 64 bytes). When set,
///         the instance starts pre-keyed and the runtime `key()` method is
///         unavailable. `finish()` leaves the key in place for reuse.
struct BLAKE2b(uint digestSize = 512, immutable(ubyte)[] initKey = null)
{
    static assert(digestSize >= 8 && digestSize <= 512,
        "BLAKE2b digest size must be between 8 and 512 bits.");
    static assert(initKey.length <= 64,
        "BLAKE2b compile-time key must be at most 64 bytes.");
    BLAKE2Impl!(ulong, digestSize, B2B_IV, 12, 32, 24, 16, 63, initKey) instance;
    alias instance this;
}

/// BLAKE2s structure template.
///
/// Use this if you wish to set a custom digest size or bake a key in at
/// compile-time. It is recommended to use the BLAKE2s256 alias over this.
///
/// Params:
///     digestSize = Output digest size in bits. Optional.
///     initKey = Optional compile-time key (at most 32 bytes). When set,
///         the instance starts pre-keyed and the runtime `key()` method is
///         unavailable. `finish()` leaves the key in place for reuse.
///
/// Examples:
/// ---
/// // Defines BLAKE2s160 with Template API, OOP API, and helper function.
/// alias BLAKE2s160 = BLAKE2s!(160);
/// auto blake2s160Of(T...)(T data) { return digest!(BLAKE2s160, T)(data); }
/// alias BLAKE2s160Digest = WrapperDigestKeyed!BLAKE2s160;
/// ---
struct BLAKE2s(uint digestSize = 256, immutable(ubyte)[] initKey = null)
{
    static assert(digestSize >= 8 && digestSize <= 256,
        "BLAKE2s digest size must be between 8 and 256 bits.");
    static assert(initKey.length <= 32,
        "BLAKE2s compile-time key must be at most 32 bytes.");
    BLAKE2Impl!(uint, digestSize, B2S_IV, 10, 16, 12, 8, 7, initKey) instance;
    alias instance this;
}

/// BLAKE2 implementation shared by BLAKE2b and BLAKE2s.
///
/// Params:
///     T = Type alias. ulong for BLAKE2b and uint for BLAKE2s. Untested with other types.
///     digestSize = Digest size in bits.
///     iv = Initial vectors. If userkey is supplied, this is ignored.
///     ROUNDS = Number of rounds when compressing.
///     R1 = R1 value for G function.
///     R2 = R2 value for G function.
///     R3 = R3 value for G function.
///     R4 = R4 value for G function.
///     initKey = Optional compile-time key. When non-empty, the instance
///         starts pre-keyed and the runtime `key()` method is removed.
///
/// Throws: No exceptions are thrown.
private struct BLAKE2Impl(T, uint digestSize, alias iv,
    size_t ROUNDS, uint R1, uint R2, uint R3, uint R4,
    immutable(ubyte)[] initKey = null)
{
@safe:
@nogc:
nothrow:
pure:

    static assert(digestSize > 0, "Digest size must be higher than zero.");
    static assert(digestSize % 8 == 0, "Digest size must be divisible by 8.");
    static assert(initKey.length <= 8 * T.sizeof,
        "Compile-time key is larger than the state size.");

    /// Internal block size in bits. 1024 for BLAKE2b, 512 for BLAKE2s.
    /// This is what `std.digest.hmac` uses to size the HMAC ipad/opad.
    enum blockSize = messageSize * 8;

    /// Initiate or reset the state of the instance.
    void start()
    {
        this = typeof(this).init;
    }

    // NOTE: If compile-time key given, remove .key function.
    //       Because otherwise the state will be corrupted and will produce a wrong hash.
    //       This static if guard is the most direct and early possible way
    //       to learn that this not the correct thing to do.
    static if (initKey.length == 0)
    {
        /// Initiates a key with digest.
        ///
        /// This is meant to be used after the digest initiation.
        /// The key limit is 64 bytes for BLAKE2b and 32 bytes for
        /// BLAKE2s, as specified by RFC 7693.
        ///
        /// The key is refused if it exceeds the maximum key size, or
        /// when there is already a key or data.
        ///
        /// This method is not available when a compile-time key was
        /// supplied via the `initKey` template parameter.
        /// Params: input = Key.
        /// Returns: true if accepted, false if key wasn't accepted.
        bool key(scope const(ubyte)[] input)
        {
            if (input.length > stateSize)
                return false;
            if (status & STATUS_HASDATA)
                return false;

            // RFC 7693: kk=0 is unkeyed hashing, so no key block is
            // processed and the digest must match the unkeyed one.
            if (input.length == 0)
            {
                status |= STATUS_HASDATA;
                return true;
            }

            h[0] ^= (input.length << 8);
            // The key block must be zero-padded to a full message block,
            // and the buffer is void-initialized, so clear it first.
            m8[0 .. $] = 0;
            put(input);
            c = messageSize;
            return true;
        }
    }

    /// Feed the algorithm with data.
    ///
    /// Also implements the $(REF isOutputRange, std,range,primitives)
    /// interface for `ubyte` and `const(ubyte)[]`.
    /// Params: input = Input data to digest
    void put(scope const(ubyte)[] input...) @trusted
    {
        status |= STATUS_HASDATA;

        // Top up a partially filled block first.
        if (c > 0 && c < messageSize)
        {
            size_t n = messageSize - c;
            if (n > input.length)
                n = input.length;
            m8[c .. c + n] = input[0 .. n];
            c += n;
            input = input[n .. $];
        }

        if (input.length == 0)
            return;

        // A full buffered block is only compressed once more data follows,
        // because the final block must go through finish().
        if (c == messageSize)
        {
            t[0] += messageSize;
            if (t[0] < messageSize)
                ++t[1]; // Overflow
            compress(m.ptr);
            c = 0;
        }

        // Compress whole blocks directly from the input, no copying.
        // Strictly more than one block must remain so that the final block
        // is buffered for finish(). Requires T-aligned input.
        if (cast(size_t) input.ptr % T.alignof == 0)
        {
            while (input.length > messageSize)
            {
                t[0] += messageSize;
                if (t[0] < messageSize)
                    ++t[1]; // Overflow
                compress(cast(const(T)*) input.ptr);
                input = input[messageSize .. $];
            }
        }
        else // Unaligned: copy blocks through the buffer.
        {
            while (input.length > messageSize)
            {
                t[0] += messageSize;
                if (t[0] < messageSize)
                    ++t[1]; // Overflow
                m8[0 .. messageSize] = input[0 .. messageSize];
                compress(m.ptr);
                input = input[messageSize .. $];
            }
        }

        // Buffer the remainder, which may be exactly one full block.
        m8[c .. c + input.length] = input[0 .. $];
        c += input.length;
    }

    /// Returns the finished hash.
    ///
    /// Per the std.digest convention, this also resets the internal state so
    /// the instance can be reused for a new digest. A runtime-supplied key is
    /// cleared. Call key() again if you want keyed reuse. A compile-time key
    /// supplied via the `initKey` template parameter is preserved, so the
    /// instance is immediately ready for another keyed hash.
    /// Returns: Digest.
    ubyte[digestSizeBytes] finish()
    {
        // Final counter update
        t[0] += c;
        if (t[0] < c)
            ++t[1];

        // Zero-pad message buffer
        m8[c .. $] = 0;
        f = T.max;
        compress(m.ptr);

        // The digest is the little-endian serialization of h (RFC 7693 §3.3).
        version (BigEndian)
        {
            foreach (ref w; h)
                w = bswap(w);
        }

        // Copy out digest, then reset the whole state. start() clears t, c,
        // m, h, f and status. This is important because the old code left
        // the finalization flag set, so a subsequent put()/finish() without
        // an explicit start() produced a garbage hash.
        ubyte[digestSizeBytes] result = h8[0 .. digestSizeBytes];
        start();
        return result;
    }

private:
    /// Digest size in bytes, as digestSize is in bits.
    enum digestSizeBytes = digestSize / 8;
    /// Message size in bytes.
    enum messageSize = 16 * T.sizeof;
    /// State size in bytes.
    enum stateSize = 8 * T.sizeof;

    static if (initKey.length > 0)
    {
        /// Compile-time zero-padded key block used as the default state of
        /// the input message buffer when an initKey is supplied. Built with
        /// an element-wise loop to keep the lambda @nogc under DMD. A slice
        /// assignment from `initKey[]` gets flagged as a GC allocation.
        private enum ubyte[16 * T.sizeof] initKeyBlock = ()
        {
            ubyte[16 * T.sizeof] b = 0;
            foreach (i, v; initKey)
                b[i] = v;
            return b;
        }();

        union  // input message buffer (keyed)
        {
            ubyte[16 * T.sizeof] m8 = initKeyBlock; /// Message (m) as ubyte
            T[16] m; /// Message (m)
        }
    }
    else
    {
        union  // input message buffer
        {
            ubyte[16 * T.sizeof] m8 = void; /// Message (m) as ubyte
            T[16] m; /// Message (m)
        }
    }

    //           3 2 1 0
    // p[0] = 0x0101kknn
    // kk - Key size. Zero unless a compile-time key was supplied via initKey.
    // nn - Digest size in bytes.
    enum p0 = 0x0101_0000 ^ digestSizeBytes ^ (cast(uint) initKey.length << 8);
    union  // state
    {
        T[8] h = (iv[0] ^ p0) ~ iv[1 .. $];
        ubyte[stateSize] h8; /// State in byte-size
    }

    T[2] t; /// Total count of input size (t).
    /// Counter, index for input message. When a compile-time key is used,
    /// the first block is pre-filled with the padded key, so the counter
    /// starts at messageSize — the next put() will compress the key block
    /// before accepting any new data.
    size_t c = initKey.length > 0 ? messageSize : 0;
    /// Finalization flag (f0 in RFC 7693). Zero while data is being fed;
    /// finish() sets all bits so that v[14] = IV6 ^ f0 marks the last block.
    T f;

    int status; /// Internal status flags.

    /// Compress one block from message words m into h.
    @(PLAIN_ROTATE)
    void compress(const(T)* m) @trusted
    {
        // The work vector lives in scalars rather than a T[16]: DMD does not
        // scalarize arrays, so an array here forces every G through memory
        // and costs about half the throughput.
        T v0 = h[0], v1 = h[1], v2 = h[2], v3 = h[3];
        T v4 = h[4], v5 = h[5], v6 = h[6], v7 = h[7];
        T v8 = iv[0], v9 = iv[1], v10 = iv[2], v11 = iv[3];
        T v12 = t[0] ^ iv[4], v13 = t[1] ^ iv[5], v14 = f ^ iv[6], v15 = iv[7];

        // Unrolled so the sigma indices are compile-time constants,
        // making each message word a direct load.
        static foreach (round; 0 .. ROUNDS)
        {{
            enum s = SIGMA[round];

            //a   b   c    d    x            y
            G(v0, v4, v8, v12, le(m[s[0]]), le(m[s[1]]));
            G(v1, v5, v9, v13, le(m[s[2]]), le(m[s[3]]));
            G(v2, v6, v10, v14, le(m[s[4]]), le(m[s[5]]));
            G(v3, v7, v11, v15, le(m[s[6]]), le(m[s[7]]));
            G(v0, v5, v10, v15, le(m[s[8]]), le(m[s[9]]));
            G(v1, v6, v11, v12, le(m[s[10]]), le(m[s[11]]));
            G(v2, v7, v8, v13, le(m[s[12]]), le(m[s[13]]));
            G(v3, v4, v9, v14, le(m[s[14]]), le(m[s[15]]));
        }}

        h[0] ^= v0 ^ v8;
        h[1] ^= v1 ^ v9;
        h[2] ^= v2 ^ v10;
        h[3] ^= v3 ^ v11;
        h[4] ^= v4 ^ v12;
        h[5] ^= v5 ^ v13;
        h[6] ^= v6 ^ v14;
        h[7] ^= v7 ^ v15;
    }

    /// Read a message word stored little-endian (RFC 7693 §2.1).
    pragma(inline, true)
    static T le(T x)
    {
        version (BigEndian)
            return bswap(x);
        else
            return x;
    }

    pragma(inline, true)
    static void G(ref T a, ref T b, ref T c, ref T d, T x, T y)
    {
        a = a + b + x;
        d = ror(d ^ a, R1);
        c = c + d;
        b = ror(b ^ c, R2);
        a = a + b + y;
        d = ror(d ^ a, R3);
        c = c + d;
        b = ror(b ^ c, R4);
    }
}

/// BLAKE2b-512 digest of data.
auto blake2bOf(T...)(T data)
{
    return digest!(BLAKE2b512, T)(data);
}
/// Alias of blake2bOf. Since "BLAKE2" refers to BLAKE2b.
alias blake2Of = blake2bOf;
/// BLAKE2s-256 digest of data.
auto blake2sOf(T...)(T data)
{
    return digest!(BLAKE2s256, T)(data);
}

/// Deprecated alias of blake2bOf.
deprecated("Use blake2bOf") alias blake2b_Of = blake2bOf;
/// Deprecated alias of blake2Of.
deprecated("Use blake2Of") alias blake2_Of = blake2bOf;
/// Deprecated alias of blake2sOf.
deprecated("Use blake2sOf") alias blake2s_Of = blake2sOf;

/// OOP API digest with runtime keying, for digests that have a key method.
///
/// Examples:
/// ---
/// alias BLAKE2b256 = BLAKE2b!(256);
/// WrapperDigestKeyed!BLAKE2b256 dgst = new WrapperDigestKeyed!BLAKE2b256();
/// dgst.key(secret);
/// dgst.put(data);
/// ubyte[] result = dgst.finish();
/// ---
class WrapperDigestKeyed(T) if (isDigest!T && is(typeof(T.init.key(null)) == bool))
    : WrapperDigest!T
{
    /// Initiates a key with the digest.
    ///
    /// This is meant to be used right after construction, before any data
    /// has been fed. The key limit is 64 bytes for BLAKE2b and 32 bytes for
    /// BLAKE2s, as specified by RFC 7693.
    ///
    /// Throws: `Exception` if the underlying digest refuses the key, either
    /// because the key exceeds the maximum size or data was already put.
    /// Params: input = Key.
    @trusted void key(scope const(ubyte)[] input)
    {
        import std.exception : enforce;

        enforce(_digest.key(input), "Key was not accepted");
    }
}

/// OOP API BLAKE2b implementation alias.
public alias BLAKE2b512Digest = WrapperDigestKeyed!BLAKE2b512;
/// OOP API BLAKE2s implementation alias.
public alias BLAKE2s256Digest = WrapperDigestKeyed!BLAKE2s256;

/// Internal alias to help compare strings
private alias toHexLower = toHexString!(LetterCase.lower);

/// Structure conforms to the Digest API.
@safe unittest
{
    assert(isDigest!BLAKE2b512);
    assert(isDigest!BLAKE2s256);
}

/// Structure emits a blockSize field.
@safe unittest
{
    assert(hasBlockSize!BLAKE2b512);
    assert(hasBlockSize!BLAKE2s256);
}

/// Default aliases digest length in bytes.
@safe unittest
{
    assert(digestLength!BLAKE2b512 == 64);
    assert(digestLength!BLAKE2s256 == 32);
}

/// Empty input.
@safe unittest
{
    assert(blake2bOf("").toHexLower() ==
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419" ~
            "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
    assert(blake2sOf("")
            .toHexLower() ==
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
}

/// No input.
@safe unittest
{
    BLAKE2b512 b2b;
    b2b.start();
    assert(b2b.finish().toHexLower() ==
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419" ~
            "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");

    BLAKE2s256 b2s;
    b2s.start();
    assert(b2s.finish()
            .toHexLower() ==
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
}

/// Hashing "abc" using the template API.
@safe unittest
{
    // @safe code enforces type safety
    static immutable ubyte[] abc = ['a', 'b', 'c'];

    BLAKE2s256 b2s;
    b2s.put(abc);
    assert(b2s.finish()
            .toHexLower() ==
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");

    BLAKE2b512 b2b;
    b2b.put(abc);
    assert(b2b.finish().toHexLower() ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" ~
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
}

/// Using digest template.
@safe unittest
{
    enum TEXT = "abc";

    assert(blake2bOf(TEXT) == digest!BLAKE2b512(TEXT));
    assert(blake2sOf(TEXT) == digest!BLAKE2s256(TEXT));
}

/// Using convenience aliases on "abc".
@safe unittest
{
    assert(blake2bOf("abc").toHexLower() ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" ~
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    assert(blake2sOf("abc")
            .toHexLower() ==
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
}

/// Using the template API to hash one million 'a'.
@system unittest
{
    ubyte[] onemilliona = new ubyte[1_000_000];
    onemilliona[] = 'a';

    BLAKE2b512 b2b;
    b2b.put(onemilliona);
    assert(b2b.finish().toHexLower() ==
            "98fb3efb7206fd19ebf69b6f312cf7b64e3b94dbe1a17107913975a793f177e1" ~
            "d077609d7fba363cbba00d05f7aa4e4fa8715d6428104c0a75643b0ff3fd3eaf");

    BLAKE2s256 b2s;
    b2s.put(onemilliona);
    assert(b2s.finish()
            .toHexLower() ==
            "bec0c0e6cde5b67acb73b81f79a67a4079ae1c60dac9d2661af18e9f8b50dfa5");
}

/// Using the OOP API.
@system unittest
{
    ubyte[] s = ['a', 'b', 'c'];

    Digest b2b = new BLAKE2b512Digest();
    b2b.put(s);
    assert(b2b.finish().toHexLower() ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" ~
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

    Digest b2s = new BLAKE2s256Digest();
    b2s.put(s);
    assert(b2s.finish()
            .toHexLower() ==
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
}

/// Template API delegate.
@system unittest
{
    // NOTE: Because the digest is a structure, it must be passed by reference.
    void doSomething(T)(ref T hash) if (isDigest!T)
    {
        hash.put(['a', 'b', 'c']);
    }

    BLAKE2b512 b2b;
    b2b.start();
    doSomething(b2b);
    assert(b2b.finish().toHexLower() ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" ~
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    BLAKE2s256 b2s;
    b2s.start();
    doSomething(b2s);
    assert(b2s.finish()
            .toHexLower() ==
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
}

/// Test minimum digest size.
@safe unittest
{
    BLAKE2b!8 b2b;
    b2b.start();
    assert(b2b.finish().length == 1);

    BLAKE2s!8 b2s;
    b2s.start();
    assert(b2s.finish().length == 1);
}

/// Test incremental usage.
@safe unittest
{
    BLAKE2b512 b2b;
    b2b.put(['a']);
    b2b.put(['b']);
    b2b.put(['c']);
    assert(b2b.finish().toHexLower() ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" ~
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

    BLAKE2s256 b2s;
    b2s.put(['a']);
    b2s.put(['b']);
    b2s.put(['c']);
    assert(b2s.finish()
            .toHexLower() ==
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
}

/// finish() must leave the instance ready for reuse — hashing the same
/// input twice on the same struct must give the same digest as two
/// fresh instances.
@safe unittest
{
    enum abcB2b =
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" ~
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
    enum abcB2s =
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";

    BLAKE2b512 b2b;
    b2b.put(['a', 'b', 'c']);
    assert(b2b.finish().toHexLower() == abcB2b);
    // No start() call — finish() must have reset us.
    b2b.put(['a', 'b', 'c']);
    assert(b2b.finish().toHexLower() == abcB2b);

    BLAKE2s256 b2s;
    b2s.put(['a', 'b', 'c']);
    assert(b2s.finish().toHexLower() == abcB2s);
    b2s.put(['a', 'b', 'c']);
    assert(b2s.finish().toHexLower() == abcB2s);

    // An empty finish() followed by normal use must also work — this
    // exercises the v14 reset, which was the specific bug.
    BLAKE2b512 b2b2;
    b2b2.finish();
    b2b2.put(['a', 'b', 'c']);
    assert(b2b2.finish().toHexLower() == abcB2b);
}

/// Test with std.digest.hmac. Note: keyed BLAKE2 is the preferred MAC per
/// RFC 7693 §2.9, but HMAC-BLAKE2 works too and is useful for interop.
@system unittest
{
    import std.string : representation;
    import std.digest.hmac : hmac;

    immutable string input =
        "The quick brown fox jumps over the lazy dog";
    auto secret = "secret".representation;

    assert(input
            .representation
            .hmac!BLAKE2s256(secret)
            .toHexLower() ==
            "e95b806f87e9477966cd5f0ca2d496bfdfa424c69e820d33e4f1007aeb6c9de1",
        "hmac+blake2s256 failed");

    assert(input
            .representation
            .hmac!BLAKE2b512(secret)
            .toHexLower() ==
            "97504d0493aaaa40b08cf700fd380f17fe32e26e008fa20f9f3f04901d9f5bf3" ~
            "3e826ea234f93bedfe7c5c50a540ad61454eb011581194cd68bff57938760ae0",
        "hmac+blake2b512 failed");
}

/// Edge cases with keying
@safe unittest
{
    BLAKE2b512 b2b;
    BLAKE2s256 b2s;

    // RFC allows zero-length keys
    assert(b2s.key([]));
    assert(b2b.key([]));
}

/// A zero-length key means unkeyed hashing (RFC 7693: kk=0), so the digest
/// must match the unkeyed digest instead of processing a bogus key block.
@safe unittest
{
    static immutable ubyte[] abc = ['a', 'b', 'c'];

    BLAKE2b512 b2b;
    assert(b2b.key([]));
    b2b.put(abc);
    assert(b2b.finish().toHexLower() ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" ~
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

    BLAKE2s256 b2s;
    assert(b2s.key([]));
    b2s.put(abc);
    assert(b2s.finish()
            .toHexLower() ==
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
}

/// Keys shorter than a message block must be zero-padded to a full block.
/// The RFC 7693 vectors only cover block-sized keys, so this uses vectors
/// generated with OpenSSL (BLAKE2BMAC/BLAKE2SMAC, key 010203, data "abc"),
/// and cross-checks the compile-time key path against the same vectors.
@safe unittest
{
    static immutable ubyte[] shortKey = [0x01, 0x02, 0x03];
    static immutable ubyte[] abc = ['a', 'b', 'c'];
    enum shortKeyB2b =
        "2188de51ffa3c6019f7f0e9eca7c83464f08156e486ed27594b44cd4ec35d500" ~
        "d1de50b142348903bae22578a8852fcb9ac2b071cf4227067782567ac4c02d46";
    enum shortKeyB2s =
        "cb4dca8c03826606aff0649e4cdfd8be4ee5c948f663bd19d335f6cd7cde5223";

    BLAKE2b512 b2b;
    assert(b2b.key(shortKey));
    b2b.put(abc);
    assert(b2b.finish().toHexLower() == shortKeyB2b);

    BLAKE2s256 b2s;
    assert(b2s.key(shortKey));
    b2s.put(abc);
    assert(b2s.finish().toHexLower() == shortKeyB2s);

    BLAKE2b!(512, shortKey) ctb2b;
    ctb2b.put(abc);
    assert(ctb2b.finish().toHexLower() == shortKeyB2b);

    BLAKE2s!(256, shortKey) ctb2s;
    ctb2s.put(abc);
    assert(ctb2s.finish().toHexLower() == shortKeyB2s);
}

@safe unittest
{
    BLAKE2b512 b2b;
    BLAKE2s256 b2s;

    // Test lengths exceeding acceptable key sizes (RFC 7693: max 32 for
    // BLAKE2s, max 64 for BLAKE2b). One byte over the limit must be rejected.
    assert(b2s.key(new ubyte[33]) == false);
    assert(b2b.key(new ubyte[65]) == false);
    assert(b2s.key(new ubyte[128]) == false);
    assert(b2b.key(new ubyte[128]) == false);

    // Test max-length keys
    assert(b2s.key(new ubyte[32]));
    assert(b2b.key(new ubyte[64]));

    // Cannot key again or key after data
    assert(b2s.key([]) == false);
    assert(b2b.key([]) == false);
}

/// Keying digests at run-time using Template API.
@system unittest
{
    import std.ascii : LetterCase;
    import std.string : representation;
    import std.conv : hexString;

    auto secret2b = hexString!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ~
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
        .representation;
    auto secret2s = hexString!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        .representation;
    immutable(ubyte)[] data = hexString!("000102").representation;

    BLAKE2b512 b2b;
    assert(b2b.key(secret2b));
    b2b.put(data);
    assert(b2b.finish().toHexLower() ==
            "33d0825dddf7ada99b0e7e307104ad07ca9cfd9692214f1561356315e784f3e5" ~
            "a17e364ae9dbb14cb2036df932b77f4b292761365fb328de7afdc6d8998f5fc1",
        "BLAKE2b secret failed");

    BLAKE2s256 b2s;
    assert(b2s.key(secret2s));
    b2s.put(data);
    assert(b2s.finish().toHexLower() ==
            "1d220dbe2ee134661fdf6d9e74b41704710556f2f6e5a091b227697445dbea6b",
        "BLAKE2s secret failed");
}

/// Keying digests at run-time using OOP API.
@system unittest
{
    import std.ascii : LetterCase;
    import std.string : representation;
    import std.conv : hexString;

    enum secret2b = cast(ubyte[]) hexString!(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ~
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    enum secret2s = cast(ubyte[]) hexString!(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    auto data = hexString!("000102").representation;

    BLAKE2b512Digest b2b = new BLAKE2b512Digest();
    b2b.key(secret2b);
    b2b.put(data);
    assert(b2b.finish().toHexLower() ==
            "33d0825dddf7ada99b0e7e307104ad07ca9cfd9692214f1561356315e784f3e5" ~
            "a17e364ae9dbb14cb2036df932b77f4b292761365fb328de7afdc6d8998f5fc1",
        "BLAKE2b secret failed");

    BLAKE2s256Digest b2s = new BLAKE2s256Digest();
    b2s.key(secret2s);
    b2s.put(data);
    assert(b2s.finish().toHexLower() ==
            "1d220dbe2ee134661fdf6d9e74b41704710556f2f6e5a091b227697445dbea6b",
        "BLAKE2s secret failed");
}

/// Keying digests at compile-time using Template API.
@system unittest
{
    import std.string : representation;
    import std.conv : hexString;

    static immutable ubyte[] secret2b = cast(immutable(ubyte)[]) hexString!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ~
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    static immutable ubyte[] secret2s = cast(immutable(ubyte)[]) hexString!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    immutable(ubyte)[] data = hexString!("000102").representation;

    // The compile-time keyed instance must match the same key applied at
    // run-time — using the official RFC 7693 test vectors.
    BLAKE2b!(512, secret2b) b2b;
    b2b.put(data);
    assert(b2b.finish().toHexLower() ==
            "33d0825dddf7ada99b0e7e307104ad07ca9cfd9692214f1561356315e784f3e5" ~
            "a17e364ae9dbb14cb2036df932b77f4b292761365fb328de7afdc6d8998f5fc1",
        "compile-time keyed BLAKE2b failed");

    BLAKE2s!(256, secret2s) b2s;
    b2s.put(data);
    assert(b2s.finish().toHexLower() ==
            "1d220dbe2ee134661fdf6d9e74b41704710556f2f6e5a091b227697445dbea6b",
        "compile-time keyed BLAKE2s failed");
}

/// Compile-time keyed instances must be reusable: after finish() the state
/// resets to the keyed init, not to the unkeyed init.
@system unittest
{
    import std.string : representation;
    import std.conv : hexString;

    static immutable ubyte[] secret2b = cast(immutable(ubyte)[]) hexString!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ~
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    immutable(ubyte)[] data = hexString!("000102").representation;
    enum expected =
        "33d0825dddf7ada99b0e7e307104ad07ca9cfd9692214f1561356315e784f3e5" ~
        "a17e364ae9dbb14cb2036df932b77f4b292761365fb328de7afdc6d8998f5fc1";

    BLAKE2b!(512, secret2b) b2b;
    b2b.put(data);
    assert(b2b.finish().toHexLower() == expected);
    // No explicit start() — the key must still be in effect.
    b2b.put(data);
    assert(b2b.finish().toHexLower() == expected);

    // Explicit start() must also preserve the compile-time key.
    b2b.start();
    b2b.put(data);
    assert(b2b.finish().toHexLower() == expected);
}

/// The runtime key() method is not available on compile-time keyed instances,
/// and the compile-time key does not affect the blockSize constant.
@safe unittest
{
    static immutable ubyte[] k = [0x01, 0x02, 0x03];
    alias KeyedB2b = BLAKE2b!(512, k);
    alias KeyedB2s = BLAKE2s!(256, k);

    static assert(!__traits(compiles, { KeyedB2b x; x.key([]); }));
    static assert(!__traits(compiles, { KeyedB2s x; x.key([]); }));

    static assert(KeyedB2b.blockSize == BLAKE2b512.blockSize);
    static assert(KeyedB2s.blockSize == BLAKE2s256.blockSize);
}

/// Keying digests at compile-time using OOP API.
///
/// Since the key is baked into the underlying struct's init state,
/// `std.digest.WrapperDigest` is sufficient — no runtime key() method
/// is needed.
@system unittest
{
    import std.string : representation;
    import std.conv : hexString;

    static immutable ubyte[] secret2b = cast(immutable(ubyte)[]) hexString!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ~
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    static immutable ubyte[] secret2s = cast(immutable(ubyte)[]) hexString!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    auto data = hexString!("000102").representation;

    alias KeyedBLAKE2b512 = BLAKE2b!(512, secret2b);
    alias KeyedBLAKE2s256 = BLAKE2s!(256, secret2s);
    alias KeyedBLAKE2b512Digest = WrapperDigest!KeyedBLAKE2b512;
    alias KeyedBLAKE2s256Digest = WrapperDigest!KeyedBLAKE2s256;

    Digest b2b = new KeyedBLAKE2b512Digest();
    b2b.put(data);
    assert(b2b.finish().toHexLower() ==
            "33d0825dddf7ada99b0e7e307104ad07ca9cfd9692214f1561356315e784f3e5" ~
            "a17e364ae9dbb14cb2036df932b77f4b292761365fb328de7afdc6d8998f5fc1",
        "compile-time keyed BLAKE2b (OOP) failed");

    // And reuse must work — reset() on WrapperDigest calls the underlying
    // struct's start(), which keeps the compile-time key in place.
    b2b.reset();
    b2b.put(data);
    assert(b2b.finish().toHexLower() ==
            "33d0825dddf7ada99b0e7e307104ad07ca9cfd9692214f1561356315e784f3e5" ~
            "a17e364ae9dbb14cb2036df932b77f4b292761365fb328de7afdc6d8998f5fc1",
        "compile-time keyed BLAKE2b (OOP) reuse failed");

    Digest b2s = new KeyedBLAKE2s256Digest();
    b2s.put(data);
    assert(b2s.finish().toHexLower() ==
            "1d220dbe2ee134661fdf6d9e74b41704710556f2f6e5a091b227697445dbea6b",
        "compile-time keyed BLAKE2s (OOP) failed");
}
