# Agreed data formats and API list (v1, 28 Nov 2026)

The code version of the data formats is in `backend/app/schemas.py`. Change both together, in the same pull request.
The data format is JSON over HTTPS (REST) plus one WebSocket for live updates. CSV is used only for exports.
All times are UTC in ISO 8601 (`2026-12-01T10:00:00Z`). Errors always come back as `{"detail": "message"}`.

## 1. Flow (sensor to backend)

The sensor sends flows in batches, with its key in a header. The backend finds the sensor from the key,
so there is no `sensor_id` in the body.

`POST /api/flows`  header `X-Sensor-Key: <key>`

```json
{
  "flows": [
    {
      "flow_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
      "src_ip": "10.0.0.5",
      "dst_ip": "10.0.0.9",
      "src_port": 51514,
      "dst_port": 22,
      "protocol": 6,
      "start_time": "2026-12-01T10:00:00Z",
      "duration_ms": 1200.5,
      "total_bytes": 18234,
      "features": { "Flow Bytes/s": 5321.2, "Total Fwd Packets": 14 }
    }
  ]
}
```

- `flow_id`: random UUID made by the sensor. The backend skips IDs it already has, so resending a batch is safe.
- `protocol`: IANA number (6 = TCP, 17 = UDP, 1 = ICMP).
- `features`: the CICFlowMeter columns the model uses, named exactly as in CIC-IDS2017 (Khalis owns the list).
- Batching: send every 2 seconds or every 100 flows, whichever comes first. At most 500 flows per request.
- Offline: if a send fails, save the batch to a local file and resend the oldest batches first when the backend is back.

Replies: `202 {"received": 100, "duplicates": 0}`. Unknown or revoked key: `401`. Bad format: `422`. Over 500 flows: `413`.

## 2. Heartbeat (sensor to backend, every 30 s)

`POST /api/sensors/heartbeat`  header `X-Sensor-Key: <key>`

```json
{ "version": "0.1.0", "buffered_flows": 0, "interface": "enp0s3" }
```

`interface` is optional (null in fake mode); the Sensors page shows it. Reply `200 {"status": "ok"}`. Unknown or deleted key: `401`.
A sensor with no heartbeat or flow batch for 3 minutes shows as **Offline**.

## 3. Alert (backend to dashboard, REST and WebSocket)

`GET /api/alerts`, `GET /api/alerts/{id}` and the WebSocket all use this same shape.

```json
{
  "id": 101,
  "created_at": "2026-12-01T10:00:03Z",
  "severity": "High",
  "confidence": 0.92,
  "detection_type": "Known attack",
  "attack_category": "Brute Force",
  "mitre": { "tactic": "Credential Access", "technique": "T1110 Brute Force" },
  "explanation": [ { "feature": "Flow Bytes/s", "impact": 0.31 } ],
  "status": "New",
  "assigned_to": null,
  "disposition": null,
  "disposition_reason": null,
  "closed_at": null,
  "sensors": ["Office gateway"],
  "rule_name": null,
  "flow": { "...": "the flow from section 1" }
}
```

- `severity`: Low, Medium, High, Critical
- `detection_type`: "Known attack" (Random Forest), "Anomaly" (Isolation Forest; `attack_category` and `mitre` are null) or "Custom rule" (a workspace detection rule matched; confidence is 1.0 and the rule sets severity and category)
- `mitre`: from a lookup table per attack category
- `explanation`: SHAP top features, highest impact first. May be null until SHAP is built; the frontend must handle null.
- `status`: New, In Progress, Escalated, Closed. On Hold was removed. An Escalated alert with `assigned_to` null waits for any Senior Analyst or above. With `assigned_to` set it has been taken by that person. `escalated_by` (a name, or "System") is set while Escalated, and `assigned_role` is the holder's role
- `assigned_to`: null, or `{"id": 3, "name": "Leika"}`
- `disposition`: True Positive, Benign Positive, False Positive. Set only when closing, and `disposition_reason` is then required.
- `sensors`: names of every sensor that saw this flow (the PRD merges duplicates from two sensors into one alert)
- `rule_name`: the custom rule that raised the alert, or null. Kept after the rule is renamed or deleted

## 4. WebSocket messages

Connect: `ws://localhost:8000/ws/alerts?token=<JWT>` (`wss://` once deployed). A missing or invalid token closes the socket with code `4401`. A dashboard only receives its own workspace's messages. Every message has a `type` and `data`:

| type | data | Used by |
| --- | --- | --- |
| `alert.created` | Alert | Alert queue (new row appears) |
| `alert.updated` | Alert | Queue and details (status, assignee, disposition changed) |
| `sensor.status` | `{"sensor_id", "name", "status": "Online"/"Offline", "last_seen"}` | Sensors page |
| `traffic.tick` | `{"sensor_id", "flows_per_sec", "alerts_last_min"}` every 5 s | Live Traffic panel |

## 5. Login and roles

`Authorization: Bearer <JWT>` on every request except sign-up, verify, login and password reset.
Roles (from the PRD): `owner`, `soc_manager`, `analyst`, `senior_analyst`, `it_admin`, `ml_engineer`, `admin`.
`soc_manager` has the same powers as `owner` for inviting and removing members, assigning alerts, handling escalations and managing the whitelist. Only the `owner` can give or remove the `soc_manager` role, and if the owner is suspended or deleted, ownership passes to the earliest-joined SOC Manager (UC-SU-30).
Trial is a workspace state (`plan: "trial"`, `trial_ends_at`), not a role.

## 6. API list

Every path starts with `/api` except `/health` and `/ws/alerts`. Lists take `?page=1&page_size=50` and return `{"items": [...], "total": 123}`.
Owners and dates match the Taiga Sprint 4 stories (both scripts).

### Sprint 4 must-have: merged by 7 Dec

| Method and path | What it does | Use case | Owner |
| --- | --- | --- | --- |
| GET `/health` | `{"status": "ok"}` (already in the skeleton) | - | Tai |
| POST `/api/auth/trial` | Start free trial: company, name, email, password. Sends verify email | UC-UU-02 | Tai |
| GET `/api/auth/verify?token=` | Verify email | UC-UU-04 | Tai |
| POST `/api/auth/login` | Returns `{access_token, role, next_step, mfa_token}`. Logged in when `next_step` is null. Otherwise there is no `access_token` yet: `mfa_code` means ask for a code, `mfa_setup` means MFA must be set up first. Locks for 15 min after 5 failed tries (wrong codes count too) | UC-SU-01 | Tai |
| POST `/api/auth/mfa/verify` | Second login step: `{mfa_token, code}`, a 6-digit code or a backup code. Returns `{access_token, role}`. Wrong code: `400`. Login step expired (10 min): `401` | MFA (new) | Tai |
| POST `/api/auth/mfa/setup` | First-time setup during login: `{mfa_token}`. Returns `{secret, otpauth_url}` for the QR code | MFA (new) | Tai |
| POST `/api/auth/mfa/enable` | Confirms setup during login: `{mfa_token, code}`. Returns `{access_token, role, backup_codes}`. The backup codes are shown once | MFA (new) | Tai |
| POST `/api/auth/logout` | Log out | UC-SU-02 | Tai |
| POST `/api/auth/forgot-password`, `/api/auth/reset-password` | Reset password (all roles) | SU/AD/ML-03 | Tai |
| GET, PATCH `/api/me` | View/update own profile: `{id, name, email, role, created_at, workspace: {plan, trial_ends_at}}` | SU/AD/ML-04, 05 | Tai |
| POST `/api/me/password` | Change password `{current_password, new_password}` | SU/AD/ML-06 | Tai |
| GET `/api/me/mfa` | `{enabled, required, backup_codes_left}` | MFA (new) | Tai |
| POST `/api/me/mfa/setup` | Turn MFA on, or move it to a new phone: `{password, code}` (`code` only if MFA is already on). Returns `{secret, otpauth_url}` | MFA (new) | Tai |
| POST `/api/me/mfa/enable` | Confirms with `{code}`. Returns `{backup_codes}` | MFA (new) | Tai |
| POST `/api/me/mfa/disable` | `{password, code}`. Roles that must use MFA get `403` | MFA (new) | Tai |
| POST `/api/me/mfa/backup-codes` | `{password, code}`. Makes 8 new backup codes and ends the old ones | MFA (new) | Tai |
| POST `/api/sensors` | Connect sensor `{name}`. Returns `{id, name, sensor_key}`; key shown once only. Trial limit 1 sensor (`403`) | UC-SU-07 | Leika |
| GET `/api/sensors` | List sensors, offline first (one page, no paging needed): items are `{id, name, status, last_seen, flows_last_hour, interface, version, created_at}` | UC-SU-27 | Leika |
| GET `/api/sensors/{id}` | One sensor, same shape (sensor details) | UC-SU-27 | Leika |
| PATCH `/api/sensors/{id}` | Rename `{name}`. Name already used in the workspace: `409` | UC-SU-28 | Leika |
| DELETE `/api/sensors/{id}` | Delete sensor (its key stops working at once) | UC-SU-29 | Leika |
| POST `/api/flows` | Ingest flows (section 1) | UC-SU-07 | Leika |
| POST `/api/sensors/heartbeat` | Heartbeat (section 2) | UC-SU-27 | Leika |
| GET, PUT `/api/settings/thresholds` | Workspace alert threshold. GET returns `{min_confidence, allowed_min, allowed_max, default}` (any member); PUT `{min_confidence}` (owner and SOC Manager), outside the global range: `422` | UC-SU-44 | Leika |
| POST `/api/settings/thresholds/reset` | Back to the global default (owner and SOC Manager) | UC-SU-44 | Leika |
| GET, PUT `/api/settings/model-improvement` | Share labelled alerts for retraining. GET returns `{share, consented_at}`; PUT `{share, agreed}`, turning on without `agreed: true`: `422`. Owner only. Sign-up (`POST /api/auth/trial`) takes optional `share_for_model_improvement` (default false) | UC-SU-51, UC-UU-02 | Leika |
| GET `/api/rules`, `/api/rules/{id}` | Custom detection rules `{id, name, description, conditions, match, severity, attack_category, is_active, alerts_triggered, created_by, created_at, updated_at}`. Any member can view | UC-SU-41 | Leika |
| POST `/api/rules`; PUT, DELETE `/api/rules/{id}` | Create, edit (incl. `is_active`) or delete a rule. Owner and SOC Manager only (others get `403`). Name already used: `409`. Each condition is `{field, operator, value, value_to}`; `match` is `all` (AND) or `any` (OR) | UC-SU-40, 42, 43 | Leika |
| GET `/api/alerts` | Queue: `?status=&open=true&severity=&detection_type=&q=&sort=-created_at&page=`. `open=true` means every status except Closed (ignored when `status` is given). `q` is at most 100 characters and searches category, detection type, source or destination IP and the alert number. `detection_type` is Known attack, Anomaly or Custom rule. After the trial ends, assign, release, notes, close and escalate return `403` | UC-SU-08 to 11 | Mahalakshmi |
| GET `/api/alerts/{id}` | Alert details | UC-SU-12 | Mahalakshmi |
| GET `/api/alerts/{id}/history` | Activity timeline `[{at, user, action, note}]` | UC-SU-13 | Mahalakshmi |
| POST `/api/alerts/{id}/assign` | Assign to self, body `{}`. New goes to In Progress. A waiting escalation can only be taken by a Senior Analyst or above. Taking an escalation from another reviewer needs `{"reason": "..."}` and a higher rank (SOC Managers can take from each other, nobody takes from an Owner), and is written to the Activity log and Audit Log. Someone else already holds it: `409` | UC-SU-15, 35 | Mahalakshmi |
| POST `/api/alerts/{id}/release` | Give the alert back, no body. In Progress goes to New. A taken escalation goes back to waiting. Only the holder | UC-SU-16 | Mahalakshmi |
| POST `/api/alerts/{id}/notes` | `{"note": "..."}`, 1 to 1000 characters, open alerts only. Added to the Activity log, cannot be edited or deleted. Returns `201` | UC-SU-13 | Mahalakshmi |
| POST `/api/alerts/{id}/close` | `{"disposition": "False Positive", "reason": "..."}`. The alert must be assigned to you first (`409` otherwise). Saves the label for retraining | UC-SU-17 | Mahalakshmi |
| GET `/api/me/triage-history` | Alerts I closed, with disposition and reason | UC-SU-18 | Mahalakshmi |
| POST `/api/alerts/{id}/escalate` | `{"reason": "..."}`. Analysts only. One click: assigns the alert to you if it is unassigned, then escalates it. Nobody is assigned afterwards, so it waits for a reviewer | UC-SU-34 | Mahalakshmi |
| GET `/api/alerts?status=Escalated` | Review escalated alerts (Senior Analyst) | UC-SU-35 | Mahalakshmi |
| GET `/api/whitelist` | List whitelist entries `[{id, ip_or_cidr, note, created_by, created_at}]`. Any workspace member can view | UC-SU-37 | Mahalakshmi |
| POST `/api/whitelist`; PATCH, DELETE `/api/whitelist/{id}` | Add, edit or delete `{ip_or_cidr, note}`. Owner and SOC Manager only (others get `403`), because matching flows raise no alert | UC-SU-36, 38, 39 | Mahalakshmi |
| WS `/ws/alerts` | Live messages (section 4) | UC-SU-08, 14 | Mahalakshmi |
| GET `/api/dashboard/summary` | Counts by severity, attack category and status for the charts | UC-SU-14 | Jerome |
| GET `/api/alerts/export.csv` | Same filters as `GET /api/alerts`, returns a CSV file | UC-SU-19 | Jerome |
| GET `/api/model/performance` | Precision, recall, F1, false positive rate of the active model | UC-SU-45 | Khalis |
| GET `/api/model/performance/workspace` | Precision, recall and false positive rate on the workspace's own closed alerts, by week and attack category: `?date_from=&date_to=` | UC-SU-45 | Leika |
| POST `/api/model/retrain` | Start retraining from TP/BP/FP labels (ML Engineer only). Returns `202` and a run id | UC-ML-14 | Khalis |
| GET `/api/model/retrain/{run_id}` | How a retraining run is going, and the deploy gate result when it is done (ML Engineer only) | UC-ML-14 | Khalis |
| GET `/api/model/retrain/preview` | Labels a run would use for `?date_from=&date_to=`, by disposition, and whether a run is in progress (ML Engineer only) | UC-ML-14 | Leika |
| GET `/api/model/retrain/latest` | The most recent run since the server started, or `null` (ML Engineer only) | UC-ML-14 | Leika |

### Sprint 4 stretch: merged by 8 Dec

| Method and path | What it does | Use case | Owner |
| --- | --- | --- | --- |
| GET `/api/admin/users?q=&role=&status=` | Search accounts by ID, name or email. `role`: `customer`, `ml_engineer` or `admin`; `status`: `active`, `unverified` or `suspended`. Items are `{id, name, email, role, company, plan, status, email_verified, created_at}` (`company` and `plan` are null for staff). Admin only | UC-AD-08 | Tai |
| GET `/api/admin/users/{id}` | One account, same shape | UC-AD-09 | Tai |
| POST `/api/admin/staff` | `{name, email, role, admin_password}`, role `ml_engineer` or `admin`. Emails a 24-hour link to set the password (the Reset Password page). Used email: `409`. A wrong `admin_password` on this or the calls below is `400`, not `401` | UC-AD-07 | Tai |
| PATCH `/api/admin/users/{id}/role` | `{role, admin_password}`. Staff only, not your own account, not a suspended one. Ends the user's sessions | UC-AD-10 | Tai |
| POST `/api/admin/users/{id}/suspend`, `.../unsuspend` | `{reason, admin_password}`. Suspend ends sessions and blocks login. Their In Progress alerts escalate, taken escalations go back to waiting, both logged by System; not your own account | UC-AD-11, 12 | Tai |
| POST `/api/admin/users/{id}/mfa/reset` | `{reason, admin_password}`. For a user who lost their phone and backup codes. Turns MFA off and ends their sessions. Not your own account | MFA (new) | Tai |
| GET `/api/model/versions`; GET `/api/model/versions/{id}` | MLflow versions and their metrics | UC-ML-16, 17 | Khalis |
| GET `/api/dispositions` | Review shared dispositions | UC-ML-13 | Khalis |
| GET `/api/admin/audit-log` | `?user=&action=&from=&to=` | UC-AD-14, 15 | Tai (page: Jerome) |
| POST `/api/feedback`; GET `/api/admin/feedback`; POST `/api/admin/feedback/{id}/review` | Give feedback, admin reviews it (section 9) | UC-SU-22, UC-AD-18 | Jerome |

### Later sprints (not in Sprint 4)

Assign to a team member (`POST /api/alerts/{id}/assign` with `{"user_id": 3}`, UC-SU-32), removing members and changing their roles (UC-PU-07), plans and billing, delete user account (UC-AD-13), reports, email notifications, attack category mappings, global thresholds, scheduled retraining, rollback.


## 7. Model performance (backend to dashboard)

`GET /api/model/performance`

```json
{
  "version": "v1",
  "trained_at": "2026-12-07T12:12:40Z",
  "precision": 0.9715,
  "recall": 0.9956,
  "f1": 0.9834,
  "false_positive_rate": 0.0053,
  "labels_used": 0,
  "models": ["Random Forest", "Isolation Forest"],
  "base_dataset": "CIC-IDS2017",
  "labels_by_disposition": { "True Positive": 0, "Benign Positive": 0, "False Positive": 0 },
  "by_category": [
    { "category": "Bot", "flows": 288, "recall": 0.8333 },
    { "category": "DDoS", "flows": 25603, "recall": 0.9991 }
  ]
}
```

Send the login token in the header `Authorization: Bearer <token>`. Any logged-in user can call it; without a valid token it returns `401`.

The four scores are measured on the held-back set. The label counts are 0 until analyst labels are stored.
`by_category` lists every attack category A to Z, with the number of held-back flows (`flows`) and the share of them that raised an alert (`recall`). Precision and false positive rate per category are not given yet. The list is empty if the report has no per-category scores.
If no model has been trained yet: `404 {"detail": "No model has been trained yet."}`.

### Model performance on the workspace's own traffic (U-12)

`GET /api/model/performance/workspace?date_from=2026-11-08&date_to=2026-12-07`

Both dates are optional and included; without them it shows the last 30 days (at most 366). Any customer role can call it (staff get `403`). Only alerts raised by the models count, by the day they were raised.

```json
{
  "date_from": "2026-11-08", "date_to": "2026-12-07", "model_version": "v1",
  "closed_alerts": 42,
  "labels_by_disposition": { "True Positive": 30, "Benign Positive": 4, "False Positive": 8 },
  "flows_without_alert": 15800,
  "enough_data": true, "min_closed_alerts": 10,
  "precision": 0.7143, "recall": 0.9956, "false_positive_rate": 0.0008,
  "by_week": [{ "week_start": "2026-11-08", "closed_alerts": 6, "precision": 0.6667, "recall": 0.9956, "false_positive_rate": 0.0011 }],
  "by_category": [{ "category": "DDoS", "labels": 20, "precision": 0.9, "recall": 0.9994, "false_positive_rate": 0.0001 }]
}
```

- `precision` is the share of closed alerts marked True Positive.
- `false_positive_rate` is False Positive and Benign Positive alerts out of those alerts plus the flows that raised no alert (Benign Positive counts as not a threat, as in retraining).
- `recall` cannot come from closed alerts (missed attacks never become alerts), so it is the held-back recall of the model version that was live (section 7). It is `null` for `Unknown (anomaly)` and before a model is trained.
- `by_week` goes in 7-day steps from `date_from`. A score is `null` when there is nothing to divide by.
- `enough_data` is `false` below 10 closed alerts: the page shows "Not enough labelled alerts yet to show performance".

## 8. Retrain the model (backend to dashboard)

Training takes minutes, so the dashboard starts a run and then checks on it. Both calls are for the ML Engineer only
(`401` without a token, `403` for other roles).

`POST /api/model/retrain`

```json
{ "date_from": "2026-12-01", "date_to": "2026-12-05" }
```

Both dates are optional (leave them out to use all accepted labels). The dates are checked against the day the alert was closed, and both days are included. A label is the disposition of a closed alert. Only workspaces that opted in to model improvement share their labels, and until the review page exists every closed alert counts as accepted. The reply is `202` with the run, while it is still running:

```json
{ "run_id": "9f1c0c0e6b5a4d7c8f3e2a1b4c5d6e7f", "status": "running", "started_at": "2026-12-05T08:00:00Z",
  "finished_at": null,
  "before": { "version": "v1", "precision": 0.9701, "recall": 0.9956, "f1": 0.9827, "false_positive_rate": 0.0058 },
  "outcome": null, "error": null }
```

Errors: `409 {"detail": "A model retraining run is already in progress"}`,
`409 {"detail": "No new labels available for the selected scope"}`,
`404 {"detail": "No model has been trained yet."}`, `422` if `date_from` is after `date_to`.

`GET /api/model/retrain/{run_id}` returns the same shape. `status` is `running`, `finished` or `failed`. When it has finished:

```json
{
  "run_id": "9f1c0c0e6b5a4d7c8f3e2a1b4c5d6e7f",
  "status": "finished",
  "started_at": "2026-12-05T08:00:00Z",
  "finished_at": "2026-12-05T08:01:10Z",
  "outcome": {
    "version": "v2",
    "status": "Held",
    "improved": [{ "metric": "recall", "before": 0.9956, "after": 0.9961 }],
    "worsened": [{ "metric": "precision", "before": 0.9701, "after": 0.9688 }],
    "precision": 0.9688,
    "recall": 0.9961,
    "f1": 0.9823,
    "false_positive_rate": 0.0057,
    "analyst_labels": { "BENIGN": 12, "Bot": 3 }
  },
  "error": null
}
```

- `outcome.status` is the deploy gate result (UC-ML-14 S-2): `Auto-approved` (nothing got worse and something got better, so the new model was deployed), `Held` (a score got worse, so it
  waits for review) or `No change` (nothing changed, so it was not deployed).
- `improved` and `worsened` list the scores that moved. A metric is `precision`, `recall`, `false_positive_rate` or `recall: <attack category>`.
- If training fails, `status` is `failed`, `outcome` is `null` and `error` has a short message.
- Only one run can run at a time. Unknown run id: `404 {"detail": "No such retraining run"}`.
- Runs are kept in memory, so a server restart forgets them.
- `before` is the active model's scores when the run started (`null` fields if its report has none), so the page can show "0.97 vs 0.96".

`GET /api/model/retrain/preview?date_from=2026-12-01&date_to=2026-12-05` (dates optional, same rules as the POST) shows what a run would train on before the ML Engineer confirms (UC-ML-14 step 6):

```json
{ "labels": 15, "labels_by_disposition": { "True Positive": 3, "Benign Positive": 2, "False Positive": 10 }, "running": false }
```

`GET /api/model/retrain/latest` returns the newest run in the same shape as above, or `null` if none has run since the server started.

## 9. Feedback (dashboard to backend)

`POST /api/feedback`: a customer sends feedback (UC-SU-22). Any customer role can send it; Vigil staff (`admin`, `ml_engineer`) get `403`.

```json
{ "category": "Bug report", "rating": 4, "comments": "The alerts chart froze once." }
```

- `category` is `Bug report`, `Feature request` or `General`. `rating` is 1 to 5.
- `comments` is required and at most 1,000 characters after spaces at the ends are removed.
  Too long: `422` with the message `Comments must be 1,000 characters or less`.
- The reply is `201` with the saved entry (shape below).

`GET /api/admin/feedback?category=&rating=&status=&page=1&page_size=50`: admins only (`403` for anyone else). Feedback from every workspace,
newest first, 50 a page by default (UC-AD-18). Every filter is optional. `status` is `New` or `Reviewed`.

```json
{
  "items": [
    {
      "id": 12,
      "category": "Bug report",
      "rating": 4,
      "comments": "The alerts chart froze once.",
      "status": "New",
      "created_at": "2026-12-07T15:02:11Z",
      "sender": { "id": 7, "name": "Jerome Tan", "email": "jerome.tan@acme.com.sg" },
      "workspace": "Acme Pte Ltd"
    }
  ],
  "total": 1
}
```

`sender` is `null` if the user was deleted, and `workspace` is `null` if the workspace was deleted.

`POST /api/admin/feedback/{id}/review`: an admin marks one entry as `Reviewed` (wireframe S-05). Returns the entry. Doing it twice changes nothing.
Unknown id: `404 {"detail": "Feedback not found"}`.

## 10. Audit log (backend to Admin portal)

`GET /api/admin/audit-log?user=&action=&from=&to=&page=1&page_size=50`: admins only (`403` for anyone else). Newest first, 50 a page by default, `page_size` up to 200 (UC-AD-14, 15).

- `user` and `action` are "contains" searches, any case. `user` matches part of the name or the email.
- `from` and `to` are days like `2026-12-07`, both included. `from` after `to`: `422`.
- Opening page 1 adds an `Audit log viewed` line (UC-AD-14 step 2), so paging or exporting does not flood the log.

```json
{
  "items": [
    {
      "id": 41,
      "at": "2026-12-07T15:02:11Z",
      "user": { "id": 7, "name": "Olive Tan", "email": "olive@acme.com" },
      "role": "owner",
      "action": "Detection rule created",
      "target": "Rule 3",
      "detail": "Block SSH from outside"
    }
  ],
  "total": 1
}
```

`user` and `role` are `null` for system actions. `role` is the user's role now (the log has no role column yet).

Logged so far: detection rules, alert threshold, retraining runs, logins (`Logged in`, `Login failed`, `Account locked`), `Logged out`, `Password reset`, `Password changed`, `Profile updated`, MFA (`MFA turned on`, `MFA turned off`, `MFA backup code used`, `New MFA backup codes made`, `MFA reset`), the admin actions (`Staff account created`, `Staff role changed`, `Account suspended` and `Account unsuspended`, with the reason in `detail`) and `Audit log viewed`.

## 11. Team members and invites (backend to Team page)

The Owner or a SOC Manager invites people into their workspace (UC-PU-06). Only the Owner can invite a SOC Manager. The member gets a 24-hour link to the Reset Password page (`/reset-password?token=...&invite=1`), sets their own password there, and then logs in on the normal login page. Until Brevo is set up, the link is printed in the backend terminal.

| Method and path | Who | What it does |
| --- | --- | --- |
| GET `/api/team/members` | Owner, SOC Manager | Everyone in the workspace, Owner first, then by role |
| POST `/api/team/invites` | Owner | `{name, email, role}`. Role is `soc_manager`, `senior_analyst`, `analyst` or `it_admin`. Returns the new member, `201` |
| POST `/api/team/invites/{id}/resend` | Owner, SOC Manager | New 24-hour link. The old link stops working |
| DELETE `/api/team/invites/{id}` | Owner | Cancels an invite that was never accepted (for example a typo). The email is free again. `204` |

```json
{
  "items": [
    {
      "id": 12,
      "name": "Alex Lim",
      "email": "alex@acme.com",
      "role": "analyst",
      "status": "invited",
      "joined_at": "2026-12-18T03:10:00Z",
      "invite_expires_at": "2026-12-19T03:10:00Z"
    }
  ],
  "total": 1
}
```

`status` is `active`, `invited` (link still valid), `invite_expired` (resend or cancel it) or `suspended`. `invite_expires_at` is only set while `invited`.

Errors:

- `409`: the email already has an account (one email, one workspace), the trial is full, or the member already accepted (for resend and cancel).
- `403`: not the Owner or a SOC Manager, a SOC Manager inviting, resending or cancelling a SOC Manager invite, or the trial has ended.
- `404`: no such member in your workspace.
- `422`: a role that cannot be invited (`owner`, `admin`, `ml_engineer`), a blank name or a bad email.

The trial allows 5 people, the Owner and waiting invites included. Cancelling a waiting invite frees its place. Subscribed workspaces have no limit yet (per-seat billing comes later). Every invite, resend and cancel is written to the audit log (`Member invited`, `Invite resent`, `Invite cancelled`).