// generate_data.cpp - synthetic labelled transaction data for fraud detection (C++17)
// Compile: g++ -std=c++17 -O2 -Wall -Wextra -o gen generate_data.cpp
// Run:     ./gen [customers=50] [days=30] [seed=42]
// Output:  transactions.csv (labelled), blacklist.txt

#include <algorithm>
#include <cmath>
#include <fstream>
#include <iostream>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "transaction.h"

// ---------- Simulation models ----------
struct Customer {
    std::string id, home, device;
    int activeStartHour;                 // customer is active for 12 hours from here (UTC)
    double medianCents;                  // typical transaction size
    double ratePerDay;                   // average transactions per day
    Channel favChannel;
    std::vector<std::string> payees;     // regular transfer recipients
};

struct Spec {                            // a transaction before it gets its ID
    std::string cust;
    std::int64_t cents;
    TransactionType type;
    Channel channel;
    std::string country, dest, device;
    std::int64_t ts;
    bool fraud;
    std::string fraudType;
};

static std::mt19937_64 rng;
static double uni(double a, double b) { return std::uniform_real_distribution<double>(a, b)(rng); }
static int uniInt(int a, int b) { return std::uniform_int_distribution<int>(a, b)(rng); }
template <typename T> static const T& pick(const std::vector<T>& v) { return v[uniInt(0, (int)v.size() - 1)]; }

static const std::vector<std::string> kHomes = {"PK", "US", "GB", "AE", "DE"};
static const std::vector<std::string> kForeign = {"FR", "IN", "CN", "BR", "TR", "RU", "NG", "ZA", "MX"};
static const std::vector<std::string> kBlacklist = {"ACC-666", "ACC-667", "ACC-668"};

static std::string foreignCountry(const std::string& home) {
    std::string c;
    do { c = pick(kForeign); } while (c == home);
    return c;
}
static std::int64_t cents(double v) { return std::max<std::int64_t>(100, std::llround(v)); }

// ---------- Normal behavior ----------
static Spec normalTxn(const Customer& c, std::int64_t dayStart) {
    Spec s;
    s.cust = c.id;
    s.fraud = false;
    s.fraudType = "-";

    double r = uni(0, 1);                                   // type mix
    s.type = r < 0.60 ? TransactionType::Payment
           : r < 0.80 ? TransactionType::Withdrawal
           : r < 0.95 ? TransactionType::Transfer
                      : TransactionType::Deposit;

    switch (s.type) {
        case TransactionType::Withdrawal: s.channel = Channel::ATM; break;
        case TransactionType::Deposit:    s.channel = uni(0, 1) < 0.5 ? Channel::ATM : Channel::Mobile; break;
        case TransactionType::Transfer:   s.channel = uni(0, 1) < 0.5 ? Channel::Online : Channel::Mobile; break;
        default:
            s.channel = uni(0, 1) < 0.7 ? c.favChannel
                                        : pick(std::vector<Channel>{Channel::POS, Channel::Online, Channel::Mobile});
    }

    // log-normal amount around the customer's median (a few big, many small)
    double mult = std::exp(std::normal_distribution<double>(0.0, 0.5)(rng));
    if (s.type == TransactionType::Deposit) mult *= 2.0;
    s.cents = cents(c.medianCents * mult);

    s.dest = s.type == TransactionType::Transfer ? pick(c.payees)
           : s.type == TransactionType::Payment  ? "MER-" + std::to_string(uniInt(1, 40))
                                                 : "";
    s.country = uni(0, 1) < 0.015 ? foreignCountry(c.home) : c.home;   // rare legit travel
    s.device = uni(0, 1) < 0.03 ? c.device + "-B" : c.device;          // occasional second device
    s.ts = dayStart + (c.activeStartHour * 3600LL) + uniInt(0, 12 * 3600 - 1);
    return s;
}

// ---------- Fraud patterns ----------
static void injectFraud(const Customer& c, std::int64_t dayStart, std::vector<Spec>& out) {
    static int deviceCounter = 0;
    std::int64_t inWindow = dayStart + c.activeStartHour * 3600LL + uniInt(0, 12 * 3600 - 1);
    std::string newDevice = "DEV-X" + std::to_string(++deviceCounter);

    Spec base;
    base.cust = c.id;
    base.fraud = true;
    base.device = newDevice;

    switch (uniInt(0, 3)) {
        case 0: {                                           // 1. amount spike
            base.fraudType = "AMOUNT_SPIKE";
            base.cents = cents(c.medianCents * uni(10, 25));
            base.type = TransactionType::Payment;
            base.channel = Channel::Online;
            base.country = c.home;
            base.dest = "MER-" + std::to_string(uniInt(41, 60));
            base.ts = inWindow;
            out.push_back(base);
            break;
        }
        case 1: {                                           // 2. velocity burst (card testing)
            base.fraudType = "VELOCITY_BURST";
            base.type = TransactionType::Payment;
            base.channel = Channel::Online;
            base.country = uni(0, 1) < 0.5 ? c.home : foreignCountry(c.home);
            int n = uniInt(5, 8);
            std::int64_t t = inWindow;
            for (int i = 0; i < n; ++i) {
                base.cents = cents(c.medianCents * uni(0.5, 2.0));
                base.dest = "MER-" + std::to_string(uniInt(41, 60));
                base.ts = t;
                out.push_back(base);
                t += uniInt(5, 20);                         // seconds apart
            }
            break;
        }
        case 2: {                                           // 3. account takeover (foreign + night + big)
            base.fraudType = "ACCOUNT_TAKEOVER";
            base.cents = cents(c.medianCents * uni(8, 20));
            base.type = TransactionType::Transfer;
            base.channel = Channel::Online;
            base.country = foreignCountry(c.home);
            base.dest = "ACC-MULE-" + std::to_string(uniInt(1, 99));
            base.ts = dayStart + uniInt(1, 4) * 3600LL + uniInt(0, 3599);
            out.push_back(base);
            break;
        }
        default: {                                          // 4. blacklisted destination
            base.fraudType = "BLACKLISTED_DEST";
            base.cents = cents(c.medianCents * uni(1, 4));
            base.type = TransactionType::Transfer;
            base.channel = Channel::Mobile;
            base.country = c.home;
            base.dest = pick(kBlacklist);
            base.ts = inWindow;
            out.push_back(base);
        }
    }
}

int main(int argc, char** argv) {
    int numCustomers = argc > 1 ? std::stoi(argv[1]) : 50;
    int days         = argc > 2 ? std::stoi(argv[2]) : 30;
    unsigned seed    = argc > 3 ? static_cast<unsigned>(std::stoul(argv[3])) : 42;
    rng.seed(seed);

    const std::int64_t startTs = 1790812800;                // 2026-10-01 00:00 UTC
    const double fraudChancePerCustomerDay = 0.02;

    // 1. Build customers
    std::vector<Customer> customers;
    for (int i = 1; i <= numCustomers; ++i) {
        Customer c;
        char buf[16];
        std::snprintf(buf, sizeof buf, "C%03d", i);
        c.id = buf;
        c.home = pick(kHomes);
        c.device = "DEV-" + c.id;
        c.activeStartHour = uniInt(6, 10);                  // active 06-22 at the earliest/latest
        c.medianCents = uni(2000, 20000);                   // 20.00 - 200.00
        c.ratePerDay = uni(1.0, 3.5);
        c.favChannel = pick(std::vector<Channel>{Channel::POS, Channel::Online, Channel::Mobile});
        for (int p = 0; p < uniInt(3, 5); ++p) c.payees.push_back("ACC-" + std::to_string(uniInt(1000, 9999)));
        customers.push_back(c);
    }

    // 2. Simulate days
    std::vector<Spec> specs;
    for (int d = 0; d < days; ++d) {
        std::int64_t dayStart = startTs + d * 86400LL;
        for (const auto& c : customers) {
            int n = std::poisson_distribution<int>(c.ratePerDay)(rng);
            for (int i = 0; i < n; ++i) specs.push_back(normalTxn(c, dayStart));
            if (uni(0, 1) < fraudChancePerCustomerDay) injectFraud(c, dayStart, specs);
        }
    }

    // 3. Sort by time, then create real Transaction objects (IDs follow time order)
    std::stable_sort(specs.begin(), specs.end(), [](const Spec& a, const Spec& b) { return a.ts < b.ts; });

    std::ofstream out("transactions.csv");
    out << "id,customer_id,amount_cents,type,channel,country,dest_account,timestamp,device_id,status,label,fraud_type\n";

    std::map<std::string, int> fraudByType;
    std::map<std::string, int> byType;
    int fraudCount = 0, skipped = 0;
    for (const auto& s : specs) {
        try {
            Transaction t = Transaction::create(s.cust, s.cents, s.type, s.channel, s.country, s.dest, s.ts, s.device);
            out << t.toCsv() << ',' << (s.fraud ? "FRAUD" : "NORMAL") << ',' << s.fraudType << '\n';
            ++byType[toString(s.type)];
            if (s.fraud) { ++fraudCount; ++fraudByType[s.fraudType]; }
        } catch (const std::invalid_argument& e) {
            ++skipped;
            std::cerr << "Skipped invalid generated txn: " << e.what() << "\n";
        }
    }
    out.close();

    std::ofstream bl("blacklist.txt");
    for (const auto& a : kBlacklist) bl << a << '\n';
    bl.close();

    // 4. Self-check: every line must load back through Transaction::fromCsv
    std::ifstream in("transactions.csv");
    std::string line;
    std::getline(in, line);                                 // header
    int loaded = 0, failed = 0;
    while (std::getline(in, line)) {
        try { Transaction::fromCsv(line); ++loaded; } catch (...) { ++failed; }
    }

    // 5. Summary
    int total = loaded + failed;
    std::cout << "Generated " << total << " transactions for " << numCustomers << " customers over "
              << days << " days (seed " << seed << ")\n";
    std::cout << "Fraud: " << fraudCount << " (" << std::fixed << std::setprecision(2)
              << (total ? 100.0 * fraudCount / total : 0.0) << "%)\n";
    for (const auto& [k, v] : fraudByType) std::cout << "  " << k << ": " << v << "\n";
    std::cout << "By type:";
    for (const auto& [k, v] : byType) std::cout << "  " << k << "=" << v;
    std::cout << "\nReload check: " << loaded << " ok, " << failed << " failed, " << skipped << " skipped\n";
    std::cout << "Wrote transactions.csv and blacklist.txt\n";
    return failed == 0 ? 0 : 1;
}
