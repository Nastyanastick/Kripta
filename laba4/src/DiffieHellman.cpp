#include "DiffieHellman.h"
#include <iostream>
#include <cstring>
#include <string>
#include <boost/interprocess/shared_memory_object.hpp>
#include <boost/interprocess/managed_shared_memory.hpp>
#include <boost/interprocess/sync/interprocess_semaphore.hpp>
#include "PrimitiveRoots.h"
#include <array>

static BigInteger generatePrime(std::mt19937_64& generator) {
    const unsigned int bitLength = 32;
    while (true) {
        BigInteger candidate = 0;
        for (unsigned int i = 0; i < bitLength; ++i) {
            if ((generator() & 1ULL) != 0) candidate |= BigInteger(1) << i;
        }
        candidate |= BigInteger(1) << (bitLength - 1);
        candidate |= 1;
        if (isPrime(candidate)) return candidate;
    }
}

static BigInteger generatePrimitiveRoot(const BigInteger& p, std::mt19937_64& generator) {
    std::vector<BigInteger> primeFactors = getPrimeFactors(p - 1);
    while (true) {
        BigInteger g = 2 + generator() % (p - 3);
        if (isPrimitiveRoot(g, p, p - 1, primeFactors)) return g;
    }
}

BigInteger DiffieHellman::generatePrivateKey(const BigInteger& p, std::mt19937_64& generator) {
    if (p <= 3) throw std::invalid_argument("Invalid modulus");
    BigInteger range = p - 3;
    unsigned int bitLength = boost::multiprecision::msb(range - 1) + 1;
    while (true) {
        BigInteger candidate = 0;
        for (unsigned int i = 0; i < bitLength; ++i) {
            if ((generator() & 1ULL) != 0) candidate |= BigInteger(1) << i;
        }
        if (candidate < range) return candidate + 2;
    }
}

BigInteger DiffieHellman::calculatePublicValue(const BigInteger& g, const BigInteger& privateKey, const BigInteger& p) {
    return ModularExponentiation::calculate(g, privateKey, p);
}

BigInteger DiffieHellman::calculateSharedSecret(const BigInteger& publicValue, const BigInteger& privateKey, const BigInteger& p) {
    return ModularExponentiation::calculate(publicValue, privateKey, p);
}

void DiffieHellman::runAlice() {
    namespace bip = boost::interprocess;
    const char* memoryName = "DHSharedMemory";
    bip::shared_memory_object::remove(memoryName);
    bip::managed_shared_memory segment(bip::create_only, memoryName, 65536);
    SharedData* data = segment.construct<SharedData>("SharedData")();
    std::random_device rd;
    std::mt19937_64 generator(rd());

    BigInteger p = generatePrime(generator);
    BigInteger g = generatePrimitiveRoot(p, generator);
    std::cout << "Generated public parameters:\n";
    std::cout << "p = " << p << '\n';
    std::cout << "g = " << g << '\n';

    BigInteger a = generatePrivateKey(p, generator);
    BigInteger A = calculatePublicValue(g, a, p);

    std::strcpy(data->p, p.convert_to<std::string>().c_str());
    std::strcpy(data->g, g.convert_to<std::string>().c_str());
    std::strcpy(data->publicAlice, A.convert_to<std::string>().c_str());

    std::cout << "Alice: waiting for Bob...\n";
    std::cout << "Alice public value: " << A << '\n';

    data->aliceReady.post();

    data->bobReady.wait();

    BigInteger B(std::string(data->publicBob));
    BigInteger key = calculateSharedSecret(B, a, p);
    std::vector<uint8_t> desKey = deriveKey(key, 8);
    std::vector<uint8_t> rijndaelKey = deriveKey(key, 16);

    std::cout << "Alice received Bob's public value: " << B << '\n';
    std::cout << "Alice shared secret: " << key << '\n';

    std::cout << "DES key: ";
    for (uint8_t byte : desKey) std::cout << std::hex << static_cast<int>(byte);
    std::cout << '\n';

    std::cout << "Rijndael key: ";
    for (uint8_t byte : rijndaelKey) std::cout << std::hex << static_cast<int>(byte);
    std::cout << std::dec << '\n';
    data->bobFinished.wait();
    bip::shared_memory_object::remove(memoryName);
}

void DiffieHellman::runBob() {
    namespace bip = boost::interprocess;
    const char* memoryName = "DHSharedMemory";
    bip::managed_shared_memory segment(bip::open_only, memoryName);
    auto found = segment.find<SharedData>("SharedData");
    if (found.first == nullptr) {
        throw std::runtime_error("SharedData not found");
    }
    SharedData* data = found.first;
    data->aliceReady.wait();
    BigInteger p(std::string(data->p));
    BigInteger g(std::string(data->g));
    BigInteger A(std::string(data->publicAlice));

    std::random_device rd;
    std::mt19937_64 generator(rd());
    BigInteger b = generatePrivateKey(p, generator);
    BigInteger B = calculatePublicValue(g, b, p);

    std::strcpy(data->publicBob, B.convert_to<std::string>().c_str());

    std::cout << "Bob received Alice's public value: " << A << '\n';
    std::cout << "Bob public value: " << B << '\n';
    data->bobReady.post();

    BigInteger key = calculateSharedSecret(A, b, p);
    std::vector<uint8_t> desKey = deriveKey(key, 8);
    std::vector<uint8_t> rijndaelKey = deriveKey(key, 16);

    std::cout << "Bob shared secret: " << key << '\n';
    std::cout << "DES key: ";
    for (uint8_t byte : desKey) std::cout << std::hex << static_cast<int>(byte);
    std::cout << '\n';

    std::cout << "Rijndael key: ";
    for (uint8_t byte : rijndaelKey) std::cout << std::hex << static_cast<int>(byte);
    std::cout << std::dec << '\n';
    data->bobFinished.post();
}

static const std::array<uint32_t, 64> K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static const std::array<uint32_t, 8> initialHash = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

uint32_t rotateRight(uint32_t value, uint32_t shift) {
    return (value >> shift) | (value << (32 - shift));
}

std::vector<uint8_t> SHA256(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> message = data;
    uint64_t originalBitLength = static_cast<uint64_t>(message.size()) * 8;
    message.push_back(0x80);
    while (message.size() % 64 != 56) message.push_back(0x00);
    for (int i = 7; i >= 0; i--) {
        message.push_back(static_cast<uint8_t>(originalBitLength >> (i * 8)));
    }

    std::array<uint32_t, 8> hash = initialHash;
    for (size_t offset = 0; offset < message.size(); offset += 64) {
        std::array<uint32_t, 64> W{};
        for (size_t i = 0; i < 16; i++) {
            size_t j = offset + i * 4;
            W[i] = (static_cast<uint32_t>(message[j]) << 24) |
                (static_cast<uint32_t>(message[j + 1]) << 16) |
                (static_cast<uint32_t>(message[j + 2]) << 8) |
                (static_cast<uint32_t>(message[j + 3]));
        }
        for (size_t i = 16; i < 64; i++) {
            uint32_t s0 = rotateRight(W[i - 15], 7) ^ rotateRight(W[i - 15], 18) ^ (W[i - 15] >> 3);
            uint32_t s1 = rotateRight(W[i - 2], 17) ^ rotateRight(W[i - 2], 19) ^ (W[i - 2] >> 10);
            W[i] = W[i - 16] + s0 + W[i - 7] + s1;
        }
        uint32_t a = hash[0];
        uint32_t b = hash[1];
        uint32_t c = hash[2];
        uint32_t d = hash[3];
        uint32_t e = hash[4];
        uint32_t f = hash[5];
        uint32_t g = hash[6];
        uint32_t h = hash[7];

        for (size_t i = 0; i < 64; i++) {
            uint32_t S1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t temp1 = h + S1 + ch + K[i] + W[i];
            uint32_t S0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        hash[0] += a;
        hash[1] += b;
        hash[2] += c;
        hash[3] += d;
        hash[4] += e;
        hash[5] += f;
        hash[6] += g;
        hash[7] += h;
    }

    std::vector<uint8_t> digest;
    for (uint32_t value : hash) {
        digest.push_back(static_cast<uint8_t>(value >> 24));
        digest.push_back(static_cast<uint8_t>(value >> 16));
        digest.push_back(static_cast<uint8_t>(value >> 8));
        digest.push_back(static_cast<uint8_t>(value));
    }
    return digest;
}

std::vector<uint8_t> deriveKey(const BigInteger& sharedSecret, size_t keySize) {
    if (keySize > 32) throw std::invalid_argument("Key size is too large");

    std::string secretString = sharedSecret.convert_to<std::string>();
    std::vector<uint8_t> secretBytes(secretString.begin(), secretString.end());
    std::vector<uint8_t> hash = SHA256(secretBytes);

    return std::vector<uint8_t>(hash.begin(), hash.begin() + keySize);
}