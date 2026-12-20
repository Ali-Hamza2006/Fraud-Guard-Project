// test_transaction.cpp - demo and checks for the Transaction module
// Compile: g++ -std=c++17 -Wall -o test_txn test_transaction.cpp && ./test_txn
#include <cassert>
#include <iostream>
#include "transaction.h"

template <typename F> static void expectInvalid(const char* label, F fn) {
    try { fn(); std::cout << "FAIL (no error): " << label << "\n"; }
    catch (const std::invalid_argument& e) { std::cout << "OK rejected  : " << label << " -> " << e.what() << "\n"; }
}

int main() {
    const std::int64_t now = 1700000000;

    // 1. Valid transactions
    Transaction a = Transaction::create("C1", 12550, TransactionType::Payment, Channel::POS, "PK", "", now, "DEV-1");
    Transaction b = Transaction::create("C1", 500000, TransactionType::Transfer, Channel::Online, "US", "ACC-999", now + 60);
    std::cout << a.toString() << "\n" << b.toString() << "\n\n";

    // 2. CSV round trip
    b.setStatus(Status::Flagged);
    Transaction c = Transaction::fromCsv(b.toCsv());
    assert(c.id() == b.id() && c.amountCents() == b.amountCents() && c.status() == Status::Flagged);
    std::cout << "CSV: " << b.toCsv() << "\nRound trip OK (empty device field preserved: "
              << (Transaction::fromCsv(a.toCsv()).destAccount().empty() ? "yes" : "no") << ")\n\n";

    // 3. Validation
    expectInvalid("negative amount",  [&]{ Transaction::create("C1", -5, TransactionType::Payment, Channel::POS, "PK", "", now); });
    expectInvalid("empty customer",   [&]{ Transaction::create("", 100, TransactionType::Payment, Channel::POS, "PK", "", now); });
    expectInvalid("bad country code", [&]{ Transaction::create("C1", 100, TransactionType::Payment, Channel::POS, "Pakistan", "", now); });
    expectInvalid("transfer w/o dest",[&]{ Transaction::create("C1", 100, TransactionType::Transfer, Channel::Online, "PK", "", now); });
    expectInvalid("corrupt CSV",      [&]{ Transaction::fromCsv("1,C1,abc,PAYMENT,POS,PK,,170,,PENDING"); });
    return 0;
}
