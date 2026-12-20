// Fraud Detection System - C++17
// Compile: g++ -std=c++17 -O2 -o fraud fraud_detection.cpp
// Run:     ./fraud   (writes audit trail to fraud_log.txt)

#include <cmath>
#include <ctime>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// ---------- Data models ----------
struct Transaction {
    int id;
    std::string customerId;
    double amount;
    long long timestamp;      // seconds since epoch (UTC)
    std::string country;
    std::string destAccount;
};

class CustomerProfile {
public:
    std::string homeCountry;
    std::deque<long long> recentTimes;   // sliding window for velocity

    explicit CustomerProfile(std::string home = "PK") : homeCountry(std::move(home)) {}

    // Welford's online algorithm: running mean and std-dev with O(1) memory
    void update(const Transaction& t) {
        ++n_;
        double delta = t.amount - mean_;
        mean_ += delta / n_;
        m2_ += delta * (t.amount - mean_);
        recentTimes.push_back(t.timestamp);
    }
    void pruneWindow(long long now, long long windowSec) {
        while (!recentTimes.empty() && now - recentTimes.front() > windowSec)
            recentTimes.pop_front();
    }
    int count() const { return n_; }
    double mean() const { return mean_; }
    double stdDev() const { return n_ > 1 ? std::sqrt(m2_ / (n_ - 1)) : 0.0; }

private:
    int n_ = 0;
    double mean_ = 0.0, m2_ = 0.0;
};

struct RuleResult {
    int score = 0;
    std::string reason;
};

enum class Decision { Approve, Verify, Block };

inline std::string toString(Decision d) {
    switch (d) {
        case Decision::Approve: return "APPROVE";
        case Decision::Verify:  return "VERIFY (OTP)";
        default:                return "BLOCK";
    }
}

// ---------- Rules (polymorphism: add new rules without touching the engine) ----------
class FraudRule {
public:
    virtual ~FraudRule() = default;
    virtual RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const = 0;
};

class AmountAnomalyRule : public FraudRule {
public:
    RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const override {
        if (c.count() < 5) return {};                         // not enough history
        double z = (t.amount - c.mean()) / std::max(c.stdDev(), 1.0);
        if (z > 3.0) return {40, "Amount is unusually high (z=" + std::to_string(z).substr(0, 5) + ")"};
        return {};
    }
};

class VelocityRule : public FraudRule {
public:
    VelocityRule(int maxTxns, long long windowSec) : maxTxns_(maxTxns), windowSec_(windowSec) {}
    RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const override {
        int recent = 0;
        for (auto ts : c.recentTimes)
            if (t.timestamp - ts <= windowSec_) ++recent;
        if (recent >= maxTxns_) return {25, "Too many transactions in short time"};
        return {};
    }
private:
    int maxTxns_;
    long long windowSec_;
};

class LocationRule : public FraudRule {
public:
    RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const override {
        if (t.country != c.homeCountry) return {30, "Transaction from foreign country: " + t.country};
        return {};
    }
};

class OddHourRule : public FraudRule {
public:
    RuleResult evaluate(const Transaction& t, const CustomerProfile&) const override {
        int hour = static_cast<int>((t.timestamp / 3600) % 24);
        if (hour < 5) return {15, "Activity at unusual hour"};
        return {};
    }
};

class BlacklistRule : public FraudRule {
public:
    explicit BlacklistRule(std::unordered_set<std::string> bl) : blacklist_(std::move(bl)) {}
    RuleResult evaluate(const Transaction& t, const CustomerProfile&) const override {
        if (blacklist_.count(t.destAccount)) return {100, "Destination account is blacklisted"};
        return {};
    }
private:
    std::unordered_set<std::string> blacklist_;
};

// ---------- Engine ----------
class FraudEngine {
public:
    explicit FraudEngine(const std::string& logFile) : log_(logFile, std::ios::app) {}

    void addRule(std::unique_ptr<FraudRule> r) { rules_.push_back(std::move(r)); }
    void registerCustomer(const std::string& id, const std::string& home) {
        customers_.emplace(id, CustomerProfile(home));
    }

    Decision process(const Transaction& t) {
        auto it = customers_.find(t.customerId);
        if (it == customers_.end()) {
            log(t, 100, Decision::Block, {"Unknown customer"});
            return Decision::Block;
        }
        CustomerProfile& c = it->second;
        c.pruneWindow(t.timestamp, 3600);

        int total = 0;
        std::vector<std::string> reasons;
        for (const auto& rule : rules_) {
            RuleResult r = rule->evaluate(t, c);
            if (r.score > 0) { total += r.score; reasons.push_back(r.reason); }
        }

        Decision d = total >= 60 ? Decision::Block
                   : total >= 30 ? Decision::Verify
                                 : Decision::Approve;

        // Only learn from approved transactions so suspicious activity doesn't poison the profile
        if (d == Decision::Approve) c.update(t);

        log(t, total, d, reasons);
        return d;
    }

private:
    void log(const Transaction& t, int score, Decision d, const std::vector<std::string>& reasons) {
        log_ << "TXN " << t.id << " | cust=" << t.customerId << " | amt=" << std::fixed
             << std::setprecision(2) << t.amount << " | score=" << score
             << " | " << toString(d);
        for (const auto& r : reasons) log_ << " | " << r;
        log_ << '\n';
    }

    std::vector<std::unique_ptr<FraudRule>> rules_;
    std::unordered_map<std::string, CustomerProfile> customers_;
    std::ofstream log_;
};

// ---------- Demo ----------
int main() {
    FraudEngine engine("fraud_log.txt");
    engine.addRule(std::make_unique<AmountAnomalyRule>());
    engine.addRule(std::make_unique<VelocityRule>(4, 120));
    engine.addRule(std::make_unique<LocationRule>());
    engine.addRule(std::make_unique<OddHourRule>());
    engine.addRule(std::make_unique<BlacklistRule>(std::unordered_set<std::string>{"ACC-666"}));

    engine.registerCustomer("C1", "PK");

    const long long base = 1700000000LL - (1700000000LL % 86400) + 12 * 3600; // noon UTC
    std::vector<Transaction> txns;
    int id = 1;
    // Normal history
    for (int i = 0; i < 6; ++i)
        txns.push_back({id++, "C1", 50.0 + i * 5, base + i * 3600, "PK", "ACC-100"});
    // Suspicious cases
    txns.push_back({id++, "C1", 5000.0, base + 7 * 3600, "PK", "ACC-200"});   // huge amount
    txns.push_back({id++, "C1", 60.0,   base + 8 * 3600, "RU", "ACC-300"});   // foreign
    txns.push_back({id++, "C1", 80.0,   base + 9 * 3600, "PK", "ACC-666"});   // blacklisted
    txns.push_back({id++, "C1", 4000.0, base + 15 * 3600, "US", "ACC-400"}); // odd hour + foreign + big

    for (const auto& t : txns) {
        Decision d = engine.process(t);
        std::cout << "Txn " << t.id << " (" << t.amount << ", " << t.country << ") -> "
                  << toString(d) << '\n';
    }
    std::cout << "\nAudit trail written to fraud_log.txt\n";
    return 0;
}
