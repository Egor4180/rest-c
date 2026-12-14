#pragma once
// ============================================================================
// МОДУЛЬ INDIVIDUAL: каркас роута.
// Не содержит математики — только вызовы функций варианта.
// ============================================================================

#include <string>
#include "../../lib/httplib.h"
#include "../../database.hpp"
#include "../../json.hpp"
#include "../../routes/auth.hpp"

#include "variant_mine.hpp"

namespace Individual {
using namespace std;
using namespace httplib;

inline void init_routes(Server &svr) {

    // ─── POST /works/calc-individual ────────────────────────────────────
    svr.Post("/api/v1.1/works/calc-individual", [](const Request &req, Response &res) {
        string role, name;
        int uid = Auth::auth(req, role, name);
        if (!uid) {
            res.status = 401;
            return;
        }

        auto in = TaskVariant::parse(req.body);

        string err = TaskVariant::validate(in);
        if (!err.empty()) {
            JObj o;
            o.str("error", err);
            res.status = 400;
            res.set_content(o.str(), "application/json");
            return;
        }

        auto out = TaskVariant::calculate(in);
        string result = TaskVariant::to_json(out);

        if (!db_run("INSERT INTO works (user_id,datetime,input_json,result_json,kind) "
                    "VALUES (?,?,?,?,'factorial');",
                    {to_string(uid), now_iso(), req.body, result})) {
            res.status = 500;
            return;
        }
        res.set_content(result, "application/json");
    });

    // ─── GET /works/history-individual ──────────────────────────────────
    svr.Get("/api/v1.1/works/history-individual", [](const Request &req, Response &res) {
        string role, name;
        int uid = Auth::auth(req, role, name);
        if (!uid) {
            res.status = 401;
            return;
        }

        int limit = Auth::history_limit(req);

        JArr arr;
        for (auto &r : db_all("SELECT id,datetime,input_json,result_json FROM works "
                              "WHERE user_id=? AND kind='factorial' ORDER BY id DESC LIMIT ?;",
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
} // namespace Individual