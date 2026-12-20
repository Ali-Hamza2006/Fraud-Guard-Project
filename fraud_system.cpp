// fraud_system.cpp - FraudGuard: loads data, detects fraud, evaluates results (C++17)
// Needs transaction.h, transactions.csv and blacklist.txt in the same folder.
// Compile: g++ -std=c++17 -O2 -Wall -Wextra -o fraud_system fraud_system.cpp
// Run:     ./fraud_system [transactions.csv] [blacklist.txt]
// Output:  results on screen, fraud_log.txt (flagged transactions with reasons)
//          and report.html (visual dashboard, open it in any browser)
// Option:  report.html opens automatically when the program ends; add --no-open to stop that

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "transaction.h"

// ---------- Settings (change these to tune the system) ----------
struct Config {
    double zThreshold = 3.0;          // amount rule: flag if amount is this many std-devs above average
    int minHistory = 5;               // amount rule: need this many past approved txns first
    int velocityMax = 3;              // velocity rule: flag if this many earlier attempts ...
    std::int64_t velocityWindow = 120;// ... happened within this many seconds
    int lateHourBefore = 5;           // odd-hour rule: hours 0..4 UTC
    int scoreAmount = 40, scoreVelocity = 35, scoreLocation = 30, scoreOddHour = 15, scoreBlacklist = 100;
    int verifyScore = 30;             // score >= this: ask for OTP
    int blockScore = 60;              // score >= this: block
};

enum class Decision { Approve, Verify, Block };
static std::string decisionName(Decision d) {
    return d == Decision::Approve ? "APPROVE" : d == Decision::Verify ? "VERIFY (OTP)" : "BLOCK";
}

// ---------- Customer profile ----------
class CustomerProfile {
public:
    std::string homeCountry;
    explicit CustomerProfile(std::string home = "") : homeCountry(std::move(home)) {}

    // Welford's method: running average and standard deviation without storing history
    void learn(double amount) {
        ++n_;
        double delta = amount - mean_;
        mean_ += delta / n_;
        m2_ += delta * (amount - mean_);
    }
    void recordAttempt(std::int64_t ts) {
        attempts_.push_back(ts);
        while (!attempts_.empty() && ts - attempts_.front() > 3600) attempts_.pop_front();
    }
    int attemptsWithin(std::int64_t now, std::int64_t windowSec) const {
        int c = 0;
        for (auto ts : attempts_) if (now - ts <= windowSec) ++c;
        return c;
    }
    int count() const { return n_; }
    double mean() const { return mean_; }
    double stdDev() const { return n_ > 1 ? std::sqrt(m2_ / (n_ - 1)) : 0.0; }

private:
    int n_ = 0;
    double mean_ = 0.0, m2_ = 0.0;
    std::deque<std::int64_t> attempts_;   // times of all recent attempts (approved or not)
};

// ---------- Rules ----------
struct RuleResult {
    int score = 0;
    std::string rule, reason;
};

class FraudRule {
public:
    virtual ~FraudRule() = default;
    virtual RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const = 0;
};

class AmountAnomalyRule : public FraudRule {
public:
    explicit AmountAnomalyRule(const Config& cfg) : cfg_(cfg) {}
    RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const override {
        if (c.count() < cfg_.minHistory) return {};
        double z = (t.amount() - c.mean()) / std::max(c.stdDev(), 1.0);
        if (z > cfg_.zThreshold) {
            std::ostringstream os;
            os << "Amount " << std::fixed << std::setprecision(2) << t.amount()
               << " is far above this customer's average " << c.mean();
            return {cfg_.scoreAmount, "AMOUNT", os.str()};
        }
        return {};
    }
private:
    Config cfg_;
};

class VelocityRule : public FraudRule {
public:
    explicit VelocityRule(const Config& cfg) : cfg_(cfg) {}
    RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const override {
        int recent = c.attemptsWithin(t.timestamp(), cfg_.velocityWindow);
        if (recent >= cfg_.velocityMax)
            return {cfg_.scoreVelocity, "VELOCITY",
                    std::to_string(recent) + " earlier transactions within " +
                    std::to_string(cfg_.velocityWindow) + " seconds"};
        return {};
    }
private:
    Config cfg_;
};

class LocationRule : public FraudRule {
public:
    explicit LocationRule(const Config& cfg) : cfg_(cfg) {}
    RuleResult evaluate(const Transaction& t, const CustomerProfile& c) const override {
        if (t.country() != c.homeCountry)
            return {cfg_.scoreLocation, "LOCATION", "Made from " + t.country() + ", home country is " + c.homeCountry};
        return {};
    }
private:
    Config cfg_;
};

class OddHourRule : public FraudRule {
public:
    explicit OddHourRule(const Config& cfg) : cfg_(cfg) {}
    RuleResult evaluate(const Transaction& t, const CustomerProfile&) const override {
        if (t.hourUtc() < cfg_.lateHourBefore)
            return {cfg_.scoreOddHour, "ODD_HOUR", "Made at unusual hour " + std::to_string(t.hourUtc()) + ":00 UTC"};
        return {};
    }
private:
    Config cfg_;
};

class BlacklistRule : public FraudRule {
public:
    BlacklistRule(const Config& cfg, std::unordered_set<std::string> bl) : cfg_(cfg), bl_(std::move(bl)) {}
    RuleResult evaluate(const Transaction& t, const CustomerProfile&) const override {
        if (!t.destAccount().empty() && bl_.count(t.destAccount()))
            return {cfg_.scoreBlacklist, "BLACKLIST", "Destination " + t.destAccount() + " is blacklisted"};
        return {};
    }
private:
    Config cfg_;
    std::unordered_set<std::string> bl_;
};

// ---------- Engine ----------
struct EngineResult {
    Decision decision = Decision::Approve;
    int score = 0;
    std::vector<RuleResult> hits;
};

class FraudEngine {
public:
    FraudEngine(const Config& cfg, const std::string& logPath) : cfg_(cfg), log_(logPath) {}

    void addRule(std::unique_ptr<FraudRule> r) { rules_.push_back(std::move(r)); }
    void registerCustomer(const std::string& id, const std::string& home) { customers_[id] = CustomerProfile(home); }

    EngineResult process(Transaction& t) {
        auto it = customers_.try_emplace(t.customerId(), CustomerProfile(t.country())).first;
        CustomerProfile& c = it->second;

        EngineResult r;
        for (const auto& rule : rules_) {
            RuleResult h = rule->evaluate(t, c);
            if (h.score > 0) { r.score += h.score; r.hits.push_back(h); }
        }
        r.decision = r.score >= cfg_.blockScore ? Decision::Block
                   : r.score >= cfg_.verifyScore ? Decision::Verify : Decision::Approve;

        c.recordAttempt(t.timestamp());                       // every attempt counts for speed checks
        if (r.decision == Decision::Approve) c.learn(t.amount()); // only approved ones shape the profile

        t.setStatus(r.decision == Decision::Approve ? Status::Approved
                  : r.decision == Decision::Verify  ? Status::Flagged : Status::Blocked);

        if (r.decision != Decision::Approve) {                // audit trail of flagged transactions
            log_ << "Txn " << t.id() << " | " << t.customerId() << " | " << t.timeString() << " | "
                 << std::fixed << std::setprecision(2) << t.amount() << " | score " << r.score
                 << " | " << decisionName(r.decision);
            for (const auto& h : r.hits) log_ << "\n    - " << h.reason;
            log_ << "\n";
        }
        return r;
    }

private:
    Config cfg_;
    std::vector<std::unique_ptr<FraudRule>> rules_;
    std::unordered_map<std::string, CustomerProfile> customers_;
    std::ofstream log_;
};

// ---------- Loader ----------
struct Labeled {
    Transaction txn;
    bool fraud;
    std::string fraudType;
};

static std::vector<std::string> splitCsv(const std::string& line) {
    std::vector<std::string> f;
    std::size_t start = 0, pos;
    while ((pos = line.find(',', start)) != std::string::npos) {
        f.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    f.push_back(line.substr(start));
    return f;
}

static std::vector<Labeled> loadTransactions(const std::string& path, int& badLines) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("Cannot open " + path);
    std::vector<Labeled> out;
    std::string line;
    std::getline(in, line);                                   // header
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        try {
            auto f = splitCsv(line);
            Transaction t = Transaction::fromCsv(line);
            bool fraud = f.size() > 10 && f[10] == "FRAUD";
            out.push_back({t, fraud, f.size() > 11 ? f[11] : "-"});
        } catch (const std::exception&) {
            ++badLines;
        }
    }
    return out;
}

static std::unordered_set<std::string> loadBlacklist(const std::string& path) {
    std::unordered_set<std::string> bl;
    std::ifstream in(path);
    if (!in) { std::cerr << "Warning: " << path << " not found, using an empty blacklist\n"; return bl; }
    std::string line;
    while (std::getline(in, line)) if (!line.empty()) bl.insert(line);
    return bl;
}

static std::string pct(double num, double den) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(1) << (den > 0 ? 100.0 * num / den : 0.0) << "%";
    return os.str();
}

// ---------- Visual report (HTML dashboard written by C++) ----------
struct Row {
    std::int64_t id;
    std::string cust, time;
    double amount;
    std::string country;
    int score;
    std::string decision;
    bool fraud;
    std::string fraudType, reasons;
};

struct Report {
    int total = 0, tp = 0, fp = 0, tn = 0, fn = 0, approved = 0, verified = 0, blocked = 0;
    std::map<std::string, std::pair<int, int>> byType;
    std::map<std::string, int> fpByRule;
    std::vector<Row> flagged, missed;
};

static std::string esc(const std::string& s) {
    std::string o;
    for (char c : s) {
        if (c == '&') o += "&amp;";
        else if (c == '<') o += "&lt;";
        else if (c == '>') o += "&gt;";
        else o += c;
    }
    return o;
}

static double ratio(double n, double d) { return d > 0 ? 100.0 * n / d : 0.0; }
static std::string num1(double v) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(1) << v;
    return os.str();
}

static bool writeHtmlReport(const std::string& path, const Report& R, const Config& cfg, const std::string& csvPath) {
    std::ofstream o(path);
    if (!o) return false;

    double recall = ratio(R.tp, R.tp + R.fn), precision = ratio(R.tp, R.tp + R.fp), fpr = ratio(R.fp, R.fp + R.tn);

    o << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
         "<title>FraudGuard Report</title><style>";
    o << R"CSS(
:root{--bg:#f4f6f9;--card:#fff;--text:#1d2530;--muted:#667085;--line:#e4e7ec;--ok:#1a7f4b;--warn:#b7791f;--bad:#c0392b;--accent:#1f3864;--okbg:#e3f4ea;--warnbg:#fdf0d8;--badbg:#fbe4e1}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--text:#e6e9ee;--muted:#98a2b3;--line:#2a323d;--ok:#4cc38a;--warn:#e0a84a;--bad:#ef7b6d;--accent:#8fb0ff;--okbg:#17352a;--warnbg:#3a2f17;--badbg:#3d2220}}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,"Segoe UI",Arial,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}
.wrap{max-width:1100px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:28px;margin:0 0 4px;color:var(--accent)}
h2{font-size:18px;margin:0 0 12px;color:var(--accent)}
.sub{color:var(--muted);margin-bottom:22px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
.card,section{background:var(--card);border:1px solid var(--line);border-radius:10px}
.card{padding:14px}
.card .n{font-size:28px;font-weight:700}
.card .l{color:var(--muted);font-size:13px}
.card .h{color:var(--muted);font-size:12px;margin-top:2px}
section{padding:16px;margin-bottom:18px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;background:var(--card);position:sticky;top:0}
.bar{height:10px;border-radius:5px;background:var(--line);overflow:hidden;min-width:90px}
.bar>span{display:block;height:100%}
.g{background:var(--ok)}.y{background:var(--warn)}.r{background:var(--bad)}
.stack{display:flex;height:22px;border-radius:6px;overflow:hidden;margin:8px 0 6px}
.stack span{display:block;height:100%}
.legend{font-size:13px;color:var(--muted)}
.legend b{color:var(--text)}
.badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.b-block{background:var(--badbg);color:var(--bad)}
.b-verify{background:var(--warnbg);color:var(--warn)}
.b-ok{background:var(--okbg);color:var(--ok)}
.scroll{max-height:460px;overflow:auto;border:1px solid var(--line);border-radius:8px}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}
.tabs button{border:1px solid var(--line);background:var(--card);color:var(--text);padding:6px 12px;border-radius:16px;cursor:pointer;font-size:13px}
.tabs button.on{background:var(--accent);color:var(--card);border-color:var(--accent)}
.note{color:var(--muted);font-size:13px}
td.num{text-align:right;white-space:nowrap}
)CSS";
    o << "</style></head><body><div class=\"wrap\">";
    o << "<h1>FraudGuard Report</h1><div class=\"sub\">Rule-based banking fraud detection in C++ &middot; data: "
      << esc(csvPath) << "</div>";

    // Summary cards
    auto card = [&](const std::string& n, const std::string& l, const std::string& h) {
        o << "<div class=\"card\"><div class=\"n\">" << n << "</div><div class=\"l\">" << l
          << "</div><div class=\"h\">" << h << "</div></div>";
    };
    o << "<div class=\"cards\">";
    card(std::to_string(R.total), "Transactions", "processed");
    card(std::to_string(R.tp + R.fn), "Actual fraud", num1(ratio(R.tp + R.fn, R.total)) + "% of all");
    card(num1(recall) + "%", "Detection rate", std::to_string(R.tp) + " of " + std::to_string(R.tp + R.fn) + " fraud caught");
    card(num1(precision) + "%", "Precision", "of flags were real fraud");
    card(num1(fpr) + "%", "False-positive rate", std::to_string(R.fp) + " honest transactions flagged");
    o << "</div>";

    // Decisions
    double tot = R.total > 0 ? R.total : 1;
    o << "<section><h2>Decisions</h2><div class=\"stack\">"
      << "<span class=\"g\" style=\"width:" << ratio(R.approved, tot) << "%\"></span>"
      << "<span class=\"y\" style=\"width:" << ratio(R.verified, tot) << "%\"></span>"
      << "<span class=\"r\" style=\"width:" << ratio(R.blocked, tot) << "%\"></span></div>"
      << "<div class=\"legend\"><b>" << R.approved << "</b> approved &nbsp;&middot;&nbsp; <b>" << R.verified
      << "</b> verify (OTP) &nbsp;&middot;&nbsp; <b>" << R.blocked << "</b> blocked</div></section>";

    // Two columns: by fraud type + false alarm sources
    o << "<div class=\"grid2\"><section><h2>Detection by fraud type</h2><table><tr><th>Type</th><th>Caught</th><th></th></tr>";
    for (const auto& [type, pr] : R.byType) {
        double p = ratio(pr.first, pr.second);
        o << "<tr><td>" << esc(type) << "</td><td class=\"num\">" << pr.first << " / " << pr.second << " (" << num1(p)
          << "%)</td><td><div class=\"bar\"><span class=\"" << (p >= 90 ? "g" : p >= 60 ? "y" : "r")
          << "\" style=\"width:" << p << "%\"></span></div></td></tr>";
    }
    o << "</table></section><section><h2>What causes false alarms</h2>";
    if (R.fpByRule.empty()) o << "<p class=\"note\">No honest transactions were flagged.</p>";
    else {
        o << "<table><tr><th>Rule</th><th>Honest transactions flagged</th></tr>";
        for (const auto& [rule, n] : R.fpByRule) o << "<tr><td>" << esc(rule) << "</td><td class=\"num\">" << n << "</td></tr>";
        o << "</table>";
    }
    o << "<p class=\"note\">Honest customers who spend more than usual or travel abroad can look suspicious to fixed rules. "
         "Raising a threshold lowers false alarms but may miss fraud.</p></section></div>";

    // Flagged table with filter
    o << "<section><h2>Flagged transactions (" << R.flagged.size() << ")</h2><div class=\"tabs\" id=\"tabs\">"
         "<button class=\"on\" onclick=\"f('all',this)\">All</button>"
         "<button onclick=\"f('block',this)\">Blocked</button>"
         "<button onclick=\"f('verify',this)\">Verify (OTP)</button>"
         "<button onclick=\"f('caught',this)\">Real fraud caught</button>"
         "<button onclick=\"f('false',this)\">False alarms</button></div>"
         "<div class=\"scroll\"><table id=\"flags\"><thead><tr><th>Txn</th><th>Customer</th><th>Time (UTC)</th>"
         "<th>Amount</th><th>Country</th><th>Score</th><th>Decision</th><th>Outcome</th><th>Why</th></tr></thead><tbody>";
    for (const auto& r : R.flagged) {
        bool blk = r.decision == "BLOCK";
        o << "<tr data-k=\"" << (blk ? "block" : "verify") << (r.fraud ? " caught" : " false") << "\"><td>" << r.id
          << "</td><td>" << esc(r.cust) << "</td><td>" << esc(r.time) << "</td><td class=\"num\">" << std::fixed
          << std::setprecision(2) << r.amount << "</td><td>" << esc(r.country) << "</td><td class=\"num\">" << r.score
          << "</td><td><span class=\"badge " << (blk ? "b-block" : "b-verify") << "\">" << esc(r.decision) << "</span></td><td>"
          << (r.fraud ? "<span class=\"badge b-ok\">Fraud caught: " + esc(r.fraudType) + "</span>"
                      : "<span class=\"badge b-verify\">False alarm</span>")
          << "</td><td>" << esc(r.reasons) << "</td></tr>";
    }
    o << "</tbody></table></div></section>";

    // Missed fraud
    o << "<section><h2>Fraud that was missed (" << R.missed.size() << ")</h2>";
    if (R.missed.empty()) o << "<p class=\"note\">No fraud was missed.</p>";
    else {
        o << "<div class=\"scroll\"><table><tr><th>Txn</th><th>Customer</th><th>Time (UTC)</th><th>Amount</th><th>Country</th>"
             "<th>Type</th><th>Score</th></tr>";
        for (const auto& r : R.missed)
            o << "<tr><td>" << r.id << "</td><td>" << esc(r.cust) << "</td><td>" << esc(r.time) << "</td><td class=\"num\">"
              << std::fixed << std::setprecision(2) << r.amount << "</td><td>" << esc(r.country) << "</td><td>"
              << esc(r.fraudType) << "</td><td class=\"num\">" << r.score << "</td></tr>";
        o << "</table></div><p class=\"note\">These looked normal to every rule, or scored below the verify threshold. "
             "Early transactions of a fast burst are hard to catch until the speed rule has seen enough of them.</p>";
    }
    o << "</section>";

    // Settings
    o << "<section><h2>Settings used</h2><table><tr><th>Setting</th><th>Value</th></tr>"
      << "<tr><td>Amount rule: flag above this many standard deviations</td><td>" << cfg.zThreshold << "</td></tr>"
      << "<tr><td>Speed rule: earlier attempts / seconds</td><td>" << cfg.velocityMax << " / " << cfg.velocityWindow << "</td></tr>"
      << "<tr><td>Odd-hour rule: before hour (UTC)</td><td>" << cfg.lateHourBefore << "</td></tr>"
      << "<tr><td>Scores: amount / speed / location / odd hour / blacklist</td><td>" << cfg.scoreAmount << " / "
      << cfg.scoreVelocity << " / " << cfg.scoreLocation << " / " << cfg.scoreOddHour << " / " << cfg.scoreBlacklist << "</td></tr>"
      << "<tr><td>Verify (OTP) from score / block from score</td><td>" << cfg.verifyScore << " / " << cfg.blockScore << "</td></tr>"
      << "</table></section>";

    o << "<script>function f(k,b){document.querySelectorAll('#tabs button').forEach(function(x){x.classList.remove('on')});"
         "b.classList.add('on');document.querySelectorAll('#flags tbody tr').forEach(function(r){"
         "r.style.display=(k==='all'||r.dataset.k.split(' ').indexOf(k)>=0)?'':'none'})}</script>";
    o << "</div></body></html>\n";
    return true;
}

int main(int argc, char** argv) {
    std::vector<std::string> pos;
    bool openReport = true;                                   // report opens automatically at the end
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--no-open") openReport = false; else pos.push_back(a);
    }
    std::string csvPath = pos.size() > 0 ? pos[0] : "transactions.csv";
    std::string blPath  = pos.size() > 1 ? pos[1] : "blacklist.txt";
    Config cfg;

    // 1. Load data
    int badLines = 0;
    std::vector<Labeled> data;
    try {
        data = loadTransactions(csvPath, badLines);
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\nRun generate_data first, and run this program from the project folder.\n";
        return 1;
    }
    std::stable_sort(data.begin(), data.end(),
                     [](const Labeled& a, const Labeled& b) { return a.txn.timestamp() < b.txn.timestamp(); });
    auto blacklist = loadBlacklist(blPath);
    std::cout << "Loaded " << data.size() << " transactions (" << badLines << " bad lines skipped) and "
              << blacklist.size() << " blacklisted accounts\n";

    // 2. Set up engine; each customer's home country = the country they use most
    FraudEngine engine(cfg, "fraud_log.txt");
    engine.addRule(std::make_unique<AmountAnomalyRule>(cfg));
    engine.addRule(std::make_unique<VelocityRule>(cfg));
    engine.addRule(std::make_unique<LocationRule>(cfg));
    engine.addRule(std::make_unique<OddHourRule>(cfg));
    engine.addRule(std::make_unique<BlacklistRule>(cfg, blacklist));

    std::map<std::string, std::map<std::string, int>> countryCounts;
    for (const auto& d : data) ++countryCounts[d.txn.customerId()][d.txn.country()];
    for (const auto& [cust, m] : countryCounts) {
        auto best = std::max_element(m.begin(), m.end(),
                                     [](const auto& a, const auto& b) { return a.second < b.second; });
        engine.registerCustomer(cust, best->first);
    }

    // 3. Run detection and compare with the true labels
    int tp = 0, fp = 0, tn = 0, fn = 0, approved = 0, verified = 0, blocked = 0;
    std::map<std::string, std::pair<int, int>> byType;        // fraud type -> (caught, total)
    std::map<std::string, int> fpByRule;                      // which rules cause false alarms
    std::vector<std::string> sampleFlagged, missed;
    Report rep;

    for (auto& d : data) {
        EngineResult r = engine.process(d.txn);
        bool flagged = r.decision != Decision::Approve;
        (r.decision == Decision::Approve ? approved : r.decision == Decision::Verify ? verified : blocked)++;

        if (d.fraud) {
            ++byType[d.fraudType].second;
            if (flagged) { ++tp; ++byType[d.fraudType].first; } else ++fn;
        } else {
            if (flagged) { ++fp; for (const auto& h : r.hits) ++fpByRule[h.rule]; } else ++tn;
        }
        if (flagged && sampleFlagged.size() < 8) {
            std::ostringstream os;
            os << "  Txn " << d.txn.id() << "  " << d.txn.customerId() << "  " << std::fixed << std::setprecision(2)
               << d.txn.amount() << "  " << decisionName(r.decision) << "  [" << (d.fraud ? d.fraudType : "normal")
               << "]  " << (r.hits.empty() ? "" : r.hits[0].reason);
            sampleFlagged.push_back(os.str());
        }
        if (d.fraud && !flagged && missed.size() < 5) {
            std::ostringstream os;
            os << "  Txn " << d.txn.id() << "  " << d.txn.customerId() << "  " << std::fixed << std::setprecision(2)
               << d.txn.amount() << "  " << d.fraudType << "  (" << d.txn.country() << ")";
            missed.push_back(os.str());
        }
        if (flagged || d.fraud) {                             // keep rows for the HTML report
            std::string why;
            for (const auto& h : r.hits) why += (why.empty() ? "" : "; ") + h.reason;
            if (why.empty()) why = "No rule fired";
            Row row{static_cast<std::int64_t>(d.txn.id()), d.txn.customerId(), d.txn.timeString(), d.txn.amount(),
                    d.txn.country(), r.score, decisionName(r.decision), d.fraud, d.fraudType, why};
            if (flagged) rep.flagged.push_back(row);
            else rep.missed.push_back(row);
        }
    }

    // 4. Report
    int total = static_cast<int>(data.size());
    std::cout << "\n=============== FraudGuard Results ===============\n";
    std::cout << "Transactions processed : " << total << "\n";
    std::cout << "Actual fraud           : " << (tp + fn) << " (" << pct(tp + fn, total) << ")\n";
    std::cout << "Decisions              : " << approved << " approved, " << verified << " verify (OTP), "
              << blocked << " blocked\n\n";

    std::cout << "Confusion matrix (flagged = verify or block)\n";
    std::cout << "                  Flagged   Approved\n";
    std::cout << "  Actual fraud  " << std::setw(8) << tp << std::setw(11) << fn << "\n";
    std::cout << "  Actual normal " << std::setw(8) << fp << std::setw(11) << tn << "\n\n";

    std::cout << "Detection rate (recall)  : " << pct(tp, tp + fn) << "  (fraud caught)\n";
    std::cout << "Precision                : " << pct(tp, tp + fp) << "  (flags that were real fraud)\n";
    std::cout << "False-positive rate      : " << pct(fp, fp + tn) << "  (honest transactions flagged)\n\n";

    std::cout << "Detection by fraud type\n";
    for (const auto& [type, pr] : byType)
        std::cout << "  " << std::left << std::setw(18) << type << std::right << pr.first << " / " << pr.second
                  << "  (" << pct(pr.first, pr.second) << ")\n";

    std::cout << "\nRules behind false alarms (honest transactions flagged)\n";
    for (const auto& [rule, n] : fpByRule) std::cout << "  " << std::left << std::setw(10) << rule << std::right << n << "\n";

    std::cout << "\nSample of flagged transactions\n";
    for (const auto& s : sampleFlagged) std::cout << s << "\n";
    std::cout << "\nFraud that was missed (first " << missed.size() << ")\n";
    for (const auto& s : missed) std::cout << s << "\n";

    std::cout << "\nFull list of flagged transactions with reasons: fraud_log.txt\n";

    rep.total = total; rep.tp = tp; rep.fp = fp; rep.tn = tn; rep.fn = fn;
    rep.approved = approved; rep.verified = verified; rep.blocked = blocked;
    rep.byType = byType; rep.fpByRule = fpByRule;
    if (writeHtmlReport("report.html", rep, cfg, csvPath)) {
        std::cout << "Visual dashboard written to report.html" << (openReport ? " (opening in your browser...)" : "") << "\n";
        if (openReport) {
#ifdef _WIN32
            int rc = std::system("start report.html"); (void)rc;
#elif defined(__APPLE__)
            int rc = std::system("open report.html"); (void)rc;
#else
            int rc = std::system("xdg-open report.html"); (void)rc;
#endif
        }
    } else {
        std::cerr << "Could not write report.html\n";
    }
    return 0;
}
