#include "PrimitiveRoots.h"
#include "../../laba2/include/algorithms/EuclideanGcd.h"
#include "../../laba2/include/algorithms/EulerFunction.h"
#include "../../laba2/include/algorithms/ModularExponentiation.h"


bool hasPrimitiveRoots(const BigInteger& n) {
    BigInteger value = n;
    if (value == 2 || value == 4) return true;
    if (value % 2 == 0) value /= 2;
    if (value % 2 == 0) return false;
    BigInteger p = 3;
    while (p <= value / p && value % p != 0) p += 2;
    if (p > value / p) return isPrime(value);
    while (value % p == 0) value /= p;
    return value == 1;
}

std::vector<BigInteger> getPrimeFactors(BigInteger n) {
    std::vector<BigInteger> factors;
    for (BigInteger p = 2; p <= n / p; p++) {
        if (n % p == 0) {
            factors.push_back(p);
            while (n % p == 0) n /= p;
        }
    }
    if (n > 1) factors.push_back(n);
    return factors;
}

bool isPrimitiveRoot(const BigInteger& g, const BigInteger& n, const BigInteger& m, const std::vector<BigInteger>& primeFactors) {
    if (ModularExponentiation::calculate(g, m, n) != 1) return false;
    for (const BigInteger& q : primeFactors) {
        if (ModularExponentiation::calculate(g, m / q, n) == 1) return false;
    }
    return true;
}

std::vector<BigInteger> findPrimitiveRoots(const BigInteger& n) {
    if (n < 2) throw Error::INVALID_N;
    if (!hasPrimitiveRoots(n)) return {};
    BigInteger m = EulerFunction::byPrimeFactorization(n);
    std::vector<BigInteger> primeFactors = getPrimeFactors(m);
    BigInteger g = 0;
    for (BigInteger candidate = 1; candidate < n; candidate++) {
        if (isPrimitiveRoot(candidate, n, m, primeFactors)) {
            g = candidate;
            break;
        }
    }
    if (g == 0) return {};

    std::vector<BigInteger> roots;
    for (BigInteger i = 1; i <= m; i++) {
        if (EuclideanGcd::calculate(i, m) == 1) {
            roots.push_back(ModularExponentiation::calculate(g, i, n));
        }
    }
    return roots;
}