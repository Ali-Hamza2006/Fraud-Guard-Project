// transaction.h - Transaction module for the fraud detection system (C++17)
#pragma once

#include <atomic>
#include <cctype>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// ---------- Enums (type-safe categories) ----------
enum class TransactionType { Deposit, Withdrawal, Transfer, Payment };
enum class Channel { ATM, Online, Mobile, POS };
enum class Status { Pending, Approved, Flagged, Blocked };

inline std::string toString(TransactionType t) {
    switch (t) {
        case TransactionType::Deposit:    return "DEPOSIT";
        case TransactionType::Withdrawal: return "WITHDRAWAL";
        case TransactionType::Transfer:   return "TRANSFER";
        default:                          return "PAYMENT";
    }
}
inline std::string toString(Channel c) {
    switch (c) {
        case Channel::ATM:    return "ATM";
        case Channel::Online: return "ONLINE";
        case Channel::Mobile: return "MOBILE";
        default:              return "POS";
    }
}
inline std::string toString(Status s) {
    switch (s) {
        case Status::Pending:  return "PENDING";
        case Status::Approved: return "APPROVED";
        case Status::Flagged:  return "FLAGGED";
        default:               return "BLOCKED";
    }
}

inline TransactionType parseType(const std::string& s) {
    if (s == "DEPOSIT") return TransactionType::Deposit;
    if (s == "WITHDRAWAL") return TransactionType::Withdrawal;
    if (s == "TRANSFER") return TransactionType::Transfer;
    if (s == "PAYMENT") return TransactionType::Payment;
    throw std::invalid_argument("Unknown transaction type: " + s);
}
inline Channel parseChannel(const std::string& s) {
    if (s == "ATM") return Channel::ATM;
    if (s == "ONLINE") return Channel::Online;
    if (s == "MOBILE") return Channel::Mobile;
    if (s == "POS") return Channel::POS;
    throw std::invalid_argument("Unknown channel: " + s);
}
inline Status parseStatus(const std::string& s) {
    if (s == "PENDING") return Status::Pending;
    if (s == "APPROVED") return Status::Approved;
    if (s == "FLAGGED") return Status::Flagged;
    if (s == "BLOCKED") return Status::Blocked;
    throw std::invalid_argument("Unknown status: " + s);
}

// ---------- Transaction ----------
class Transaction {
public:
    // Factory: the ONLY way to build a Transaction, so every object is guaranteed valid.
    // amountCents: money stored as integer cents to avoid floating-point rounding errors.
    static Transaction create(const std::string& customerId,
                              std::int64_t amountCents,
                              TransactionType type,
                              Channel channel,
                              const std::string& country,
                              const std::string& destAccount,
                              std::int64_t timestamp,
                              const std::string& deviceId = "") {
        return Transaction(nextId(), customerId, amountCents, type, channel,
                           country, destAccount, timestamp, deviceId, Status::Pending);
    }

    // Rebuild from CSV line: id,customer,cents,type,channel,country,dest,epoch,device,status
    static Transaction fromCsv(const std::string& line) {
        std::vector<std::string> f;                           // split keeping empty fields
        std::size_t start = 0, pos;
        while ((pos = line.find(',', start)) != std::string::npos) {
            f.push_back(line.substr(start, pos - start));
            start = pos + 1;
        }
        f.push_back(line.substr(start));
        if (f.size() < 9) throw std::invalid_argument("CSV line has too few fields");
        return Transaction(toInt(f[0], "id"), f[1], toInt(f[2], "amount"), parseType(f[3]),
                           parseChannel(f[4]), f[5], f[6], toInt(f[7], "timestamp"), f[8],
                           f.size() > 9 ? parseStatus(f[9]) : Status::Pending);
    }

    // ----- Getters (fields are immutable except status) -----
    std::int64_t id() const { return id_; }
    const std::string& customerId() const { return customerId_; }
    std::int64_t amountCents() const { return amountCents_; }
    double amount() const { return amountCents_ / 100.0; }     // convenience for statistics
    TransactionType type() const { return type_; }
    Channel channel() const { return channel_; }
    const std::string& country() const { return country_; }
    const std::string& destAccount() const { return destAccount_; }
    std::int64_t timestamp() const { return timestamp_; }
    const std::string& deviceId() const { return deviceId_; }
    Status status() const { return status_; }

    int hourUtc() const { return static_cast<int>((timestamp_ / 3600) % 24); }
    void setStatus(Status s) { status_ = s; }

    std::string timeString() const {
        std::time_t t = static_cast<std::time_t>(timestamp_);
        std::tm tm{};
#ifdef _WIN32
        gmtime_s(&tm, &t);
#else
        gmtime_r(&t, &tm);
#endif
        std::ostringstream os;
        os << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
        return os.str();
    }

    std::string toCsv() const {
        std::ostringstream os;
        os << id_ << ',' << customerId_ << ',' << amountCents_ << ',' << ::toString(type_) << ','
           << ::toString(channel_) << ',' << country_ << ',' << destAccount_ << ',' << timestamp_
           << ',' << deviceId_ << ',' << ::toString(status_);
        return os.str();
    }

    std::string toString() const {
        std::ostringstream os;
        os << "Txn#" << id_ << " [" << timeString() << "] " << customerId_ << " "
           << ::toString(type_) << " " << std::fixed << std::setprecision(2) << amount()
           << " via " << ::toString(channel_) << " from " << country_
           << " -> " << (destAccount_.empty() ? "-" : destAccount_)
           << " (" << ::toString(status_) << ")";
        return os.str();
    }

private:
    Transaction(std::int64_t id, std::string customerId, std::int64_t cents, TransactionType type,
                Channel channel, std::string country, std::string dest, std::int64_t ts,
                std::string device, Status status)
        : id_(id), customerId_(std::move(customerId)), amountCents_(cents), type_(type),
          channel_(channel), country_(std::move(country)), destAccount_(std::move(dest)),
          timestamp_(ts), deviceId_(std::move(device)), status_(status) {
        validate();
    }

    void validate() const {
        if (customerId_.empty())  throw std::invalid_argument("customerId must not be empty");
        if (amountCents_ <= 0)    throw std::invalid_argument("amount must be positive");
        if (amountCents_ > 100000000000LL) throw std::invalid_argument("amount unrealistically large");
        if (timestamp_ <= 0)      throw std::invalid_argument("timestamp must be positive");
        if (country_.size() != 2 || !std::isupper(static_cast<unsigned char>(country_[0])) ||
            !std::isupper(static_cast<unsigned char>(country_[1])))
            throw std::invalid_argument("country must be a 2-letter ISO code (e.g. PK)");
        if (type_ == TransactionType::Transfer && destAccount_.empty())
            throw std::invalid_argument("transfer requires a destination account");
    }

    static std::int64_t toInt(const std::string& v, const char* field) {
        try {
            std::size_t used = 0;
            std::int64_t n = std::stoll(v, &used);
            if (used != v.size()) throw std::invalid_argument("");
            return n;
        } catch (const std::exception&) {
            throw std::invalid_argument(std::string("CSV field '") + field + "' is not a valid number: '" + v + "'");
        }
    }

    static std::int64_t nextId() {
        static std::atomic<std::int64_t> counter{1000};        // thread-safe unique IDs
        return ++counter;
    }

    std::int64_t id_;
    std::string customerId_;
    std::int64_t amountCents_;
    TransactionType type_;
    Channel channel_;
    std::string country_;
    std::string destAccount_;
    std::int64_t timestamp_;
    std::string deviceId_;
    Status status_;
};
