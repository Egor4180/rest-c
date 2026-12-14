#pragma once
// ============================================================================
// МОДУЛЬ EXAMPLE: статистический анализ (демонстрация).
// ============================================================================

#include <string>
#include <vector>
#include <sstream>
#include <numeric>
#include <cmath>
#include <algorithm>
#include <map>
#include <regex>
#include "../../lib/httplib.h"
#include "../../database.hpp"
#include "../../json.hpp"
#include "../../routes/auth.hpp"

namespace Example {
using namespace std;
using namespace httplib;

inline bool parse(const string &body, vector<double> &out, string &err) {
    static const regex start(R"(^[ \r\n\t]*\{[ \r\n\t]*"data"[ \r\n\t]*:[ \r\n\t]*\[)");
    static const regex finish(R"(\][ \r\n\t]*\}[ \r\n\t]*$)");
    static const regex number(R"(-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?)");
    auto a = body.find('['), b = body.rfind(']');
    err = "Expected data with finite numbers";
    if (a == string::npos || b == string::npos || b <= a || a > 128 || body.size() - b > 128 ||
        !regex_match(body.substr(0, a + 1), start) || !regex_match(body.substr(b), finish))
        return false;
    size_t pos = a + 1;
    while (true) {
        auto end = min(body.find(',', pos), b);
        auto token = body.substr(pos, end - pos);
        auto left = token.find_first_not_of(" \t\r\n");
        if (left == string::npos)
            return false;
        token = token.substr(left, token.find_last_not_of(" \t\r\n") - left + 1);
        if (token.size() > 128 || !regex_match(token, number))
            return false;
        try {
            double x = stod(token);
            if (!isfinite(x))
                return false;
            out.push_back(x);
        } catch (const exception &) {
            return false;
        }
        if (end == b)
            break;
        pos = end + 1;
    }
    err.clear();
    return true;
}

inline void init_routes(Server &svr) {

    // ─── POST /works/calc ───────────────────────────────────────────────
    svr.Post("/api/v1.1/works/calc", [](const Request &req, Response &res) {
        string role, name;
        int uid = Auth::auth(req, role, name);
        if (!uid) {
            res.status = 401;
            return;
        }

        vector<double> d;
        string err;
        if (!parse(req.body, d, err)) {
            JObj o;
            o.str("error", err);
            res.status = 400;
            res.set_content(o.str(), "application/json");
            return;
        }

        int n = (int)d.size();
        double mean = accumulate(d.begin(), d.end(), 0.0) / n;

        sort(d.begin(), d.end());
        double median = (n % 2) ? d[n / 2] : (d[n / 2 - 1] + d[n / 2]) / 2.0;

        double sq = 0;
        for (double x : d)
            sq += (x - mean) * (x - mean);
        double var = (n > 1) ? sq / (n - 1) : 0.0;

        if (!isfinite(mean) || !isfinite(median) || !isfinite(var)) {
            res.status = 400;
            return;
        }
        map<double, int> freq;
        for (double x : d)
            freq[x]++;
        double mode = d[0];
        int maxf = 0;
        for (auto &[k, c] : freq)
            if (c > maxf) {
                maxf = c;
                mode = k;
            }

        JObj o;
        o.int_("count", n);
        o.num("mean", mean);
        o.num("median", median);
        if (maxf > 1)
            o.num("mode", mode);
        else
            o.null_("mode");
        o.num("variance", var);
        o.num("std_deviation", sqrt(var));

        string result = o.str();

        // Записываем с явным datetime (в C++), а не через SQL-функцию.
        if (!db_run("INSERT INTO works (user_id,datetime,input_json,result_json,kind) "
                    "VALUES (?,?,?,?,'stats');",
                    {to_string(uid), now_iso(), req.body, result})) {
            res.status = 500;
            return;
        }
        res.set_content(result, "application/json");
    });

    // ─── GET /works/history ─────────────────────────────────────────────
    svr.Get("/api/v1.1/works/history", [](const Request &req, Response &res) {
        string role, name;
        int uid = Auth::auth(req, role, name);
        if (!uid) {
            res.status = 401;
            return;
        }

        int limit = Auth::history_limit(req);

        JArr arr;
        for (auto &r : db_all("SELECT id,datetime,input_json,result_json FROM works "
                              "WHERE user_id=? AND kind='stats' ORDER BY id DESC LIMIT ?;",
                              {to_string(uid), to_string(limit)})) {
            JObj o;
            o.int_("id", stoll(r[0]));
            o.str("datetime", r[1]);
            o.raw("input", r[2]);
            o.raw("result", r[3]);
            arr.add(o.str());
        }
        res.set_content(arr.str(), "application/json");
    });
}
} // namespace Example