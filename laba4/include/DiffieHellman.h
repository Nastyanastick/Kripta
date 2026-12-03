#pragma once

#include "../../laba2/include/laba2.h"
#include "../../laba2/include/algorithms/ModularExponentiation.h"
#include <boost/interprocess/sync/interprocess_semaphore.hpp>
#include <random>
#include <vector>
#include <cstdint>

struct SharedData {
    char p[256];
    char g[256];
    char publicAlice[256];
    char publicBob[256];

    boost::interprocess::interprocess_semaphore aliceReady{0};
    boost::interprocess::interprocess_semaphore bobReady{0};
    boost::interprocess::interprocess_semaphore bobFinished{0};
};

class DiffieHellman {
public:
    static BigInteger generatePrivateKey(const BigInteger& p, std::mt19937_64& generator);
    static BigInteger calculatePublicValue(const BigInteger& g, const BigInteger& privateKey, const BigInteger& p);
    static BigInteger calculateSharedSecret(const BigInteger& publicValue, const BigInteger& privateKey, const BigInteger& p);
    static void runAlice();
    static void runBob();
};

static uint32_t rotateRight(uint32_t value, uint32_t shift);
std::vector<uint8_t> SHA256(const std::vector<uint8_t>& data);
std::vector<uint8_t> deriveKey(const BigInteger& sharedSecret, size_t keySize);