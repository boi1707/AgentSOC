<h1 align="center">AgentSOC</h1>
<p align="center"><strong>Security Operations Workspace</strong><br>Tiếp nhận cảnh báo · Điều tra có bằng chứng · Phản ứng có người duyệt</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#network-topology">Network topology</a> ·
  <a href="#workflow">Workflow</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#validation">Security &amp; validation</a> ·
  <a href="#capstone1-demos"><strong>Watch Live Demos</strong></a> ·
  <a href="#documentation">Documentation</a>
</p>

<a id="overview"></a>

## Project Overview and Objectives

**Evidence before action.** AgentSOC is an LLM-assisted workspace for security
incident analysis and response, developed by **C1NE.05** for **Capstone Project 1,
Duy Tan University**. It complements Wazuh: receive alerts, correlate incidents,
investigate bounded evidence, explain uncertainty and support human-authorized
response with an auditable lifecycle.

Ứng dụng SOC self-hosted cho chuyên viên vận hành: **Wazuh → inbox bền vững → correlation →
Net/Host/Judge → investigation ledger → human review**. Console React/TypeScript/Tailwind,
FastAPI và worker riêng, dùng SQLite; không mang một hệ microservices nặng sang VPS.

Mặc định **không seed dữ liệu**, `LLM_MODE=mock`, `RESPONSE_MODE=dry-run`. Mock được gắn nhãn,
không phải đánh giá an ninh thật. Không tự tải model, sửa Wazuh/VPN/firewall hay triển khai VPS.

### Default branch, safe defaults and recorded laboratory scope

| Scope | Verified meaning |
| --- | --- |
| Default-branch source | Reviewed at `eb1fee0`, including application changes `43fccf0` and `155d65c` through PR #26. It already contains Copilot prepare/confirm, the managed response worker and the pfSense mTLS lease-broker client. |
| Default local configuration | Mock analysis, dry-run responses and live pfSense disabled; `AUTO_RESPONSE_MODE=disabled`. Presence of live code is not permission to enable it. |
| Capstone laboratory recordings | Three selected objectives: Web-approved containment/recovery, Telegram-approved containment/recovery and endpoint investigation without unauthorized blocking. |
| Deployment identity and broader acceptance | The media release targets source commit `66ff67b`; the exact deployed executable SHA is not established by the recordings. A fresh deployment and extended failure/acceptance scenarios still require independent verification. |

The assistant's evidence explanations are bounded and do not authorize firewall
changes. The current Copilot can prepare an intent and present a separate,
policy-validated human confirmation. Read-only pfREST diagnostics and the separate
lease broker have different responsibilities. See the
[claim-by-claim source and recording audit](docs/demos/PLAYBACK_VALIDATION.md).

<a id="architecture"></a>

## System Architecture

The API and worker share durable SQLite state. Ingestion, investigation,
notification and human review have separate boundaries; a model output is an
assessment, not an execution credential. The existing workflow definition is
retained below. Its read-only assistant node denotes evidence explanation, not
the full current Copilot action interface.

```mermaid
flowchart LR
    W[Wazuh] --> A[Authenticated ingestion]
    A --> D[(SQLite inbox)]
    D --> K[Durable worker]
    K --> I[Net / Host / Judge]
    I --> R[Analyst review]
    R --> P[Response policy]
    I --> T[TheHive / VirusTotal queues]
    P --> O[Response outbox]
    O --> S[Shuffle notification]
    D --> Q[Read-only assistant / evidence citations]
    I --> N[Proposal notification outbox]
    N --> S
    S --> TG[Telegram]
    TG --> C[Trusted Shuffle ingress / signed callback]
    C --> P
```

The approved pfSense execution path uses the managed worker and a separate mTLS
lease broker; pfREST remains a read-only diagnostics integration. The end-to-end
response diagram below shows that additional execution boundary. For detailed
storage, provenance, leases, egress and API boundaries, see
[architecture](docs/ARCHITECTURE.md), [implementation scope](docs/IMPLEMENTATION.md)
and the [current response runbook](docs/UNIFIED_LIVE_RESPONSE_UX.md). Older documents
describe their recorded revisions; they are not a statement that current `main`
lacks the broker.

<a id="network-topology"></a>

## Network Topology

The first diagram shows logical paths evidenced by the selected recordings and
the current response design. It does not assert a complete routing inventory or
that every sensor is co-located with the firewall.

```mermaid
flowchart LR
    K["Kali lab source<br/>10.100.27.10"] -->|Test traffic| PF[pfSense lab firewall]
    PF --> V["Windows lab endpoint<br/>172.22.50.10"]
    S[Snort 3 sensor] -->|Network alerts| W[Wazuh manager / indexer]
    V -->|Sysmon / Wazuh agent| W
    PF -->|Firewall logs| W
    W -->|Authenticated alert ingestion| A[AgentSOC API and worker]
    U[Web / Telegram operator] -->|Explicit confirmation| A
    A -->|Worker mTLS / scoped lease| B[Firewall-local lease broker]
    B -->|Owned PF table membership / expiry cleanup| PF
```

### Earlier WireGuard / SSH topology — historical reference

![Original AgentSOC lab-to-VPS topology over WireGuard](docs/images/architecture.svg)

This existing detailed SVG is preserved unchanged. Its SSH/nftables response
arrow, addresses and VM resource labels describe the earlier design, not the
current pfSense broker path or measured resource consumption. Wazuh, VPN and
firewall infrastructure remain operator-managed outside the application.

<a id="workflow"></a>

## End-to-End System Workflow

1. Wazuh forwards authenticated alerts into a durable raw/normalized inbox;
   source attribution and received/synthetic provenance are preserved.
2. The worker correlates entities and time windows, snapshots evidence and creates
   bounded investigation jobs.
3. Scoped tools and Net/Host/Judge produce validated, cited assessments. Missing
   evidence, provider errors and uncertainty remain visible in the ledger.
4. The operator reviews evidence in Web or Telegram. Preparation records a durable
   intent; only an explicit, authorized confirmation can admit the selected response.
5. The managed worker revalidates evidence, source/destination scope, protected
   networks, broker identity/ruleset and live acceptance before requesting a lease.
6. Runtime observations and expiry cleanup are recorded separately from independent
   traffic evidence; durable lifecycle notifications retain event and lease identity.

```mermaid
flowchart LR
    E[Received evidence / investigation snapshot] --> I[Prepared response intent]
    I --> H[Approver reviews and explicitly confirms]
    H --> P[Server policy / evidence / mode recheck]
    P --> Q[Durable managed response queue]
    Q --> W[Worker revalidates broker readiness]
    W --> B[mTLS lease broker / owned PF membership]
    B --> X[Lease expiry / owned-only cleanup]
    B --> R[Runtime observations and audit]
    X --> R
    T[Independent operator traffic observation] --> R
    R --> N[Sequenced lifecycle notification / Telegram]
```

For an uncertain endpoint incident, investigation can finish with **no firewall
response**. A high-severity alert, suspicious encoded command or AI confidence
alone does not prove compromise or authorize containment.

<a id="features"></a>

## Key Features and Original Engineering Contributions

### Original engineering contributions

- Durable authenticated ingestion, provenance-aware correlation and investigation
  snapshots, rather than replacing Wazuh detection.
- Bounded tool access, pseudonymization, guarded provider output, evidence citations
  and an investigation ledger for Net/Host/Judge.
- Shared Web/Telegram Copilot threads and durable response intents with ownership,
  role, evidence, policy, expiry and duplicate-confirmation checks.
- A managed response worker and scoped pfSense lease-broker protocol with mTLS,
  identity/ruleset binding, runtime observations and owned-only cleanup.
- Transactional outboxes, recipient receipts and lifecycle ordering that distinguish
  current state, delayed history and ambiguous legacy observations.
- A bilingual operational console, explicit unavailable/mock states, additive
  migrations, isolated tests and rollback/acceptance runbooks.

These are application and integration contributions built around the third-party
components listed below; they are not claims to have developed Wazuh, Snort,
Sysmon, pfSense, Telegram or the LLM models.

### Operational features

- Overview: global aggregates, time series alert thật theo received time và backlog.
- Alerts: filter/pagination phía server, normalized envelope, JSON gốc và liên kết incident.
- Incidents/detail: workflow riêng, evidence inventory, entity, run timeline, Net/Host/Judge, notes.
- Investigation ledger: guarded input, structured output, tool/citations, attempts, usage và error.
- Web AI Assistant: rà soát incident gần đây, giải thích verdict/đề xuất và dẫn nguồn evidence có liên kết
  tới alert/incident. Phân biệt dữ kiện đã lưu với nhận định AI; nêu rõ bằng chứng thiếu hoặc model không khả dụng.
- Giao diện **EN | VI**: đổi ngôn ngữ ngay, lưu lựa chọn qua các phiên; mặc định English cho người dùng mới.
- Response review: eligibility phía server, approve/reject và lịch sử; không nhận target do UI chọn.
- Web/Telegram dùng chung proposal theo analysis run, trạng thái quyết định, kiểm tra quyền và audit;
  proposal hết hạn hoặc stale không được thực thi, request trùng không tạo thêm response action.
- System health: DB, worker heartbeat, job age/dead letters, last alert và provider attribution.
- Audit: actor, operation, target, time và result. UTC ở storage, timezone rõ trên giao diện.

Không có graph, threat-intel hay ATT&CK coverage giả. Null/No data nghĩa là chưa có số đo.
Provider configured không có nghĩa reachable; Wazuh không được gọi connected chỉ vì API đang chạy.

### Evidence-Grounded Assistant and Human-Approved Copilot — Web / Telegram

Luồng giải thích bằng chứng dùng chung backend để giải thích **dữ kiện đã lưu**, không tạo lại kết luận điều tra.
Context gửi model chỉ gồm incident, IP nguồn/đích, rule và evidence IDs liên quan, rationale đã lưu
cùng eligibility/lý do của chính sách máy chủ; không gửi toàn bộ normalized logs.

| Bạn muốn biết | Ví dụ câu hỏi |
| --- | --- |
| Incident gần đây | “Các sự cố gần đây có gì?” |
| Incident nguy hiểm nhất | “Incident nào nguy hiểm nhất?” |
| Đề xuất chờ duyệt | “Có đề xuất nào đang chờ duyệt?” |
| Giải thích một incident | “Giải thích incident `<incident_id>`” |
| Vì sao được hoặc không được chặn | “Vì sao không được chặn incident `<incident_id>`?” |

Web hỗ trợ EN/VI và ngữ cảnh incident đang mở. Telegram hỗ trợ các câu hỏi tự nhiên,
`/ask`, `/dangerous`, `/incident` và `/why` sau kiểm tra HMAC, timestamp và operator mapping.
Các lệnh Approve/Ignore có cấu trúc vẫn là luồng riêng với quyền và chính sách hiện hữu.

**HTTP 200 không đồng nghĩa có diễn giải hợp lệ.** Chuỗi rỗng, `...`, `…`, placeholder,
JSON sai hoặc output bị cắt không được gắn `model_status=available`. Assistant retry tối đa
một lần với context nhỏ hơn, deadline và giới hạn response. Khi vẫn lỗi, trả
`interpretation=null`, `model_status=unavailable`, giữ facts, citations và stored analysis.
Chế độ mock chỉ trả dữ kiện; không giả lập một cuộc hội thoại AI.

Retry dùng **instruction khác, ngắn và tập trung hơn**, không chỉ thu nhỏ cùng prompt.
Placeholder hoặc danh sách ID lặp trả mã an toàn `model_error=placeholder_output`.
Khi không có diễn giải hợp lệ, Web và Telegram cùng hiển thị bản tóm tắt xác định từ dữ liệu đã lưu,
gắn nhãn **Stored analysis / Evidence-based summary**; đó không phải nhận định LLM mới.
Telegram chỉ gửi văn bản và tham chiếu citation, không gửi normalized evidence JSON.
Chi tiết và hướng dẫn cập nhật helper Shuffle: [Focused assistant fallback](docs/ASSISTANT_FOCUSED_FALLBACK.md).

Fixture ICMP kiểm tra luồng `10.100.27.10 → 172.22.50.10`, rule `100101`, level `7`,
stored verdict `benign`, confidence `0.92`, grounded `1`: **không đề xuất chặn** vì kết luận đã lưu
không xác lập tấn công. Đây là kiểm thử tái dựng tình huống, không phải xác minh lại incident trên VPS.

Phần giải thích bằng chứng không tự cấp quyền thực thi. Copilot hiện tại có thể chuẩn bị intent
và cung cấp bước xác nhận riêng cho approver; câu trả lời LLM không phải phê duyệt. Với cấu hình
local mặc định, giữ
`RESPONSE_MODE=dry-run` và `PFSENSE_LIVE_ENABLED=0`.
[Chẩn đoán lỗi, hợp đồng output, kiểm thử, deployment plan và rollback](docs/ASSISTANT_GROUNDING_FIX.md).

Assistant truy xuất evidence Wazuh **đã ingest vào AgentSOC**, không truy vấn Wazuh manager trực tiếp.
Copilot dùng các bước prepare/confirm riêng với kiểm tra approver và chính sách phía máy chủ;
không coi câu trả lời model hoặc lời đồng ý chung là quyền thực thi. LLM lỗi không làm mất
dữ kiện trả về hoặc thay đổi luồng ingestion/worker.
Xem [báo cáo nâng cấp AI Assistant](docs/UPGRADE_AI_ASSISTANT.md) và
[deployment readiness, validation và rollback](docs/DEPLOYMENT_READINESS.md).

<a id="technology"></a>

## Technology Stack and Integrations

| Layer | Technologies and role |
| --- | --- |
| Console | React, TypeScript, Tailwind; bilingual Web investigation and response review |
| API and orchestration | Python 3.12+, FastAPI, independent worker; SQLite durable state |
| Evidence pipeline | Wazuh alerts/indexer, Snort 3 network telemetry, Sysmon endpoint telemetry |
| LLM investigation | Configured HTTPS provider, guarded Net/Host/Judge; mock mode for isolated work |
| Containment | pfSense, firewall-local lease broker, mTLS; dry-run by default |
| SOC integrations | TheHive, VirusTotal, Shuffle, Telegram; individually configured and gated |
| Network context | Operator-managed WireGuard/VPN and lab networking |
| Verification | Pytest, Ruff, Playwright, PHP broker simulation, isolated Docker/CI validation |

<a id="integrations"></a>

### Optional integrations and operational commands

Đã có các tích hợp tùy chọn, mặc định tắt:

| Dịch vụ | Vai trò | Cơ chế |
| --- | --- | --- |
| **TheHive** | Mirror case, verdict, evidence IDs và kết quả response | Queue SQLite, remote ID, đối soát tag và checkpoint cho POST chưa rõ kết quả. |
| **VirusTotal** | Reputation bổ sung sau điều tra | Tối đa 3 public IP và tùy chọn 3 SHA256/incident; cache 24 giờ, quota chung bền vững; không tự sửa verdict/confidence. |
| **Shuffle** | Thông báo proposal và kết quả Approve/Ignore; chuyển tiếp Telegram callback | Hai outbox SQLite, event ID và recipient snapshot cố định, lease/backoff/dead-letter; AgentSOC giữ quyền quyết định. |
| **Telegram qua Shuffle** | Queries, Approve/Ignore buttons và commands cho operator được phép | HMAC callback, mapping Telegram user → local account/role; notification chat không tự có quyền approve. Hỗ trợ hai chat hoặc danh sách nhiều recipients. |

Approve vẫn ở AgentSOC. Chế độ demo không gọi các dịch vụ ngoài. Trang incident và System health
hiển thị trạng thái queue/kết quả; cấu hình không đồng nghĩa kết nối đã được xác minh.
Xem [hướng dẫn tích hợp và triển khai](docs/integrations.vi.md), [.env.example](.env.example)
và [chi tiết TheHive](docs/thehive.md). Không đưa key thật hoặc URL webhook vào Git.

Kết quả kiểm tra patch và giới hạn build/browser local được ghi riêng trong
[validation-integrations.md](docs/validation-integrations.md); báo cáo này chỉ xác minh patch tại revision của nó, không chứng nhận mọi triển khai VPS.

### Telegram commands và approval an toàn

Sau khi cấu hình trusted ingress và bot/workflow theo
[hướng dẫn Shuffle từng node](integrations/shuffle/WORKFLOWS.md), operator có thể dùng:

```text
/status
/incidents
/dangerous
/pending
/review 24h
/incident <incident_id>
/why <incident_id>
/ask <question>
/approve <incident_id> <proposal_id>
/ignore <incident_id> <proposal_id>
```

Inline Approve/Ignore buttons tham chiếu analysis-run ID; AgentSOC xác minh người gửi, local role,
run hiện tại, expiry, evidence và protected IP trước khi claim quyết định atomically. Shuffle phải
xác thực webhook Telegram trước khi ký callback HMAC; không tin user ID từ HTTP payload chưa xác thực.
`TELEGRAM_USERS` là mapping operator; `TELEGRAM_NOTIFY_CHATS` là danh sách nhận thông báo độc lập.
Không đưa bot token hoặc signing secret vào URL/button. Các workflow vẫn cần cài đặt/cấu hình thủ công;
không tuyên bố đã import hay chạy workflow thật chỉ vì có helper/template trong repo.

Mỗi action tạo một logical result event; retry notification không chạy lại mitigation. Receiver cần
dedupe theo `(event_id, chat_id)` và giữ trạng thái bền vững. Telegram vẫn có thể nhận trùng một tin
nhắn vật lý khi mất acknowledgement; không cam kết exactly-once physical delivery.

<a id="interface"></a>

## Application Interface and Screenshots

Ảnh chụp từ ứng dụng chạy local với database demo cách ly: dữ liệu synthetic được gửi qua
HTTP ingestion, worker xử lý bằng mock AI và response ở chế độ dry-run. Các số liệu trong ảnh
minh họa luồng vận hành, không phải kết quả đánh giá phát hiện trên hệ thống thật.

![AgentSOC console: tổng quan cảnh báo, incident và hàng đợi điều tra](docs/images/console-overview.png)

<details>
<summary><strong>Investigation workspace — bằng chứng, Net / Host / Judge và response review</strong></summary>

![AgentSOC incident detail với evidence inventory và Case integrations](docs/images/incident-investigation.png)

</details>

<details>
<summary><strong>Mobile — System health và External integrations</strong></summary>

<img src="docs/images/system-health-mobile.png" alt="AgentSOC System health trên màn hình mobile: database, worker và cấu hình provider" width="390" />

</details>

<a id="installation"></a>

## Installation and Configuration

<a id="quick-start"></a>

### Quick start

Cần Python 3.12+ và Node.js 22.12+. Mở đúng folder AgentSOC:

```powershell
git clone https://github.com/boi1707/AgentSOC.git
cd AgentSOC
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.lock
.\.venv\Scripts\python.exe -m scripts.dev --build
```

Mở **http://127.0.0.1:8000/console**. Launcher tạo `.env` nếu thiếu, sinh hai key ứng dụng
khác nhau khi trống, build console rồi chạy API + worker tách process. Không in key ra log.
Đăng nhập `ADMIN_USERNAME` (mặc định `admin`) bằng `ADMIN_PASSWORD`, hoặc `APPROVE_KEY` trong
`.env` khi admin password để trống. Bootstrap chỉ chạy nếu chưa có users.

`ADMIN_PASSWORD` nếu được đặt phải có ít nhất 24 ký tự. Thay đổi biến này không đổi mật khẩu
của tài khoản đã tồn tại trong database. `.env`, database, phiên đăng nhập và mật khẩu local
không được đưa lên Git; bản clone mới không có sẵn tài khoản hay mật khẩu dùng chung.

VS Code: **Tasks → Run Task → AgentSOC: local application**. Có task riêng cho demo và backend tests.
Đã clone repo thì bỏ qua hai lệnh đầu. Chạy Linux tương đương với `.venv/bin/python`.
Docker, local development và tham chiếu API: [Operations](docs/OPERATIONS.md).

<a id="demo"></a>

### Isolated local demo

```powershell
.\.venv\Scripts\python.exe -m scripts.dev --demo --build
# Terminal khác, gửi fixture qua ingestion thật:
.\.venv\Scripts\python.exe -m scripts.replay datasets/demo.jsonl --url http://127.0.0.1:8001 --fresh
```

Mở **http://127.0.0.1:8001/console**. Demo dùng `data/demo/agentsoc.db` (hoặc DEMO_DB), không dùng DB
production; lưu cờ synthetic ở alert/case và hiển thị trong UI. Demo bắt buộc mock/dry-run, tắt
Telegram, không SSH. Không seed trực tiếp case/verdict: fixture đi qua inbox, worker, tools và agents.
`--fresh` chỉ dùng demo lại; không dùng khi đối chiếu nhãn dựa trên ID cũ.

This synthetic local demo is separate from the recorded Capstone laboratory
sessions. Live broker admission and Telegram live controls are opt-in and require
the [staging acceptance and rollout gates](docs/UNIFIED_LIVE_RESPONSE_UX.md).
Do not enable them merely to reproduce the README screenshots.

<a id="validation"></a>

## Security Controls, Testing, and Validation

### Roles, session security and response policy

| Role | Quyền |
| --- | --- |
| viewer | Đọc console/evidence/ledger |
| analyst | Viewer + notes, workflow và replay |
| approver | Analyst + approve/reject response |
| admin | Approver + tạo operator qua System health/API |

Session cookie HttpOnly/SameSite=Strict, CSRF token ở memory; không lưu credential trong localStorage.
Khi dùng HTTPS đặt `SESSION_COOKIE_SECURE=1`. Dùng localhost/VPN hoặc HTTPS, không public HTTP reviewer.
Client legacy HTTP Basic `reviewer`/APPROVE_KEY vẫn có qua `/cases`; đây là credential compatibility
có quyền duyệt, không cấp cho viewer/analyst. Mỗi operator nên có tài khoản riêng.

Trong luồng Web/Telegram được trình diễn, người vận hành phải xác nhận một intent cụ thể.
Chính sách standard kiểm tra attack/confidence/groundedness; manual analyst cần lý do và network
evidence hợp lệ, không biến verdict `review` thành bằng chứng tấn công. Server kiểm tra lại IP nguồn từ
network evidence được cite, protected networks và mode. Mock/synthetic không được SSH. Intent/actor
được lưu trước executor; approve lặp không thực thi lại. Crash/timeout mơ hồ là action_unknown, không
retry SSH. `blocked` chưa có nghĩa đã verification nftables: verification_status vẫn not_verified.

Trong **`RESPONSE_MODE=dry-run`**, approval được lưu cùng kết quả mô phỏng `status=dry_run`,
`blocked=false`, `verification_status=not_verified`; không gọi SSH hay sửa firewall. Compose chính
giữ dry-run cho cả Backend/Worker. `LLM_MODE=live` chỉ cho phép phân tích, không cấp quyền blocking.

### pfSense — implemented broker path, gated live execution

Current `main` contains the managed response worker and the separate firewall-local
mTLS lease-broker client. `PfSenseAdapter` diagnostics over pfREST remain read-only;
that does not mean the separate broker implementation is absent. A fresh default
clone remains dry-run with `PFSENSE_LIVE_ENABLED=0`.

Live admission requires explicit configuration, trusted received evidence,
approver confirmation, server-side policy validation, current independent
acceptance, broker identity/ruleset binding and worker readiness. The worker alone
uses the broker credentials. A prepared intent or an LLM message is not execution.

Containment duration is the approved TTL within server limits, not a universal
24-hour interval. The selected recordings show short leases, runtime removal and
traffic recovery. Runtime PF membership and independent traffic checks are
different evidence; neither should be invented from the other.

The three Capstone recordings do not prove acceptance of every failure, restart,
rollback or deployment scenario. See [pfSense integration](docs/PFSENSE_INTEGRATION.md),
[the broker implementation/runbook](integrations/pfsense/README.md),
[current live workflow](docs/UNIFIED_LIVE_RESPONSE_UX.md), and
[source-versus-lab audit](docs/demos/PLAYBACK_VALIDATION.md).

### Validation scope

The following historical reports keep their original dates, revisions, commands
and results. They are not new test runs for this documentation change and are not
proof of the deployed laboratory build. Later revision-specific evidence is in
[unified live response validation](docs/UNIFIED_LIVE_RESPONSE_VALIDATION.md);
the selected recording evidence is linked in the demonstration section.

### AI core evidence hardening — kiểm tra local ngày 26/11/2026

Bổ sung bằng chứng Sysmon có allowlist, pseudonymization, phân biệt lịch sử với evidence
hiện tại và kiểm tra supporting citations. Role rỗng được ghi `skipped`, không gọi provider.
SHA256 reputation dùng GET-only, mặc định tắt (`VT_SHA256_ENABLED=0`), chia sẻ quota với IP.
Migration v4 chỉ bổ sung bảng hash; không viết lại snapshot đã tồn tại.

| Kiểm tra local trên nhánh `feat/ai-core-evidence-hardening` | Kết quả |
| --- | --- |
| Full backend pytest | **400 passed, 1 skipped** |
| Ruff check / format | **PASS**, 73 Python files |
| Frontend typecheck / lint / production build | **PASS** |
| Browser E2E hiện có | **3 passed** |

Đây là kết quả local với fixture/mocks, chưa có Docker/CI mới hoặc kiểm chứng VPS/live provider.
Giữ dry-run và pfSense live tắt. [Báo cáo thay đổi, giới hạn và rollback](docs/AI_CORE_EVIDENCE_HARDENING.md).

### Assistant fix — kiểm tra local ngày 26/11/2026

Bản sửa focused fallback xây trực tiếp trên baseline `013457e3face0e713765bd7194cfcab6805dca1a`.

| Kiểm tra | Kết quả |
| --- | --- |
| Toàn bộ backend pytest | **308 passed, 1 skipped** |
| Ruff check / format | **PASS**, 70 Python files (gồm integrations) |
| Frontend typecheck / lint / production build | **PASS** |
| Browser E2E — Chrome, desktop/mobile và assistant EN/VI | **3 passed** |
| npm install audit | **0 lỗ hổng được báo cáo** |

Một test gọi paid LLM được skip mặc định; còn cảnh báo deprecation Starlette/httpx.
Provider/Telegram được giả lập trong tests; chưa kiểm chứng DeepSeek, các dịch vụ ngoài
hoặc VPS thật cho bản sửa này. Chi tiết: [Assistant grounding validation](docs/ASSISTANT_GROUNDING_FIX.md).

### CI lịch sử — trước bản sửa assistant này

Kết quả đã đối chiếu với **main `c400e704a3733de0fb7c82aa2aa1139d4d356117`**, merge PR #4,
ngày 17/11/2026: [GitHub Actions run 44102987963](https://github.com/boi1707/AgentSOC/actions/runs/44102987963).
[Workflow `Backend checks`](https://github.com/boi1707/AgentSOC/actions/workflows/tests.yml)
chạy trên push và pull request; cấu hình tại [`.github/workflows/tests.yml`](.github/workflows/tests.yml).

| Kiểm tra Ubuntu CI trên commit main đã xác minh | Kết quả |
| --- | --- |
| Backend pytest — Python 3.12 | **193 passed, 1 skipped** |
| Backend pytest — Python 3.14 | **193 passed, 1 skipped** |
| Ruff check / format, replay và shell syntax | **PASS** trên cả hai Python jobs |
| Frontend typecheck / lint / production build | **PASS** |
| Browser E2E — Playwright Chromium, desktop/mobile, EN/VI và assistant | **3 passed** |
| Docker Python 3.12 image và rollback gate | **PASS — 13/13 stages**, gồm health, session/CSRF, dry-run, migration/backup và actual historical image |

Docker kiểm tra API từ localhost **bên trong container**, giữ mạng `--internal` và không publish
cổng cho Backend/Worker của bài kiểm tra chính. Hai service dùng cùng image ID/revision.
[Artifact `docker-validation-result`](https://github.com/boi1707/AgentSOC/actions/runs/44102987963/artifacts/14335789252)
ghi các stage PASS, image revision và kết quả runtime. Migration v2 thêm `callback_receipts` và
`notification_outbox`; kiểm tra bảo toàn dữ liệu, idempotency, lỗi/gián đoạn migration và online
backup/restore được thực hiện trên DB dùng một lần. Image cũ `0022d28` chạy với **bản sao** DB đã migrate;
không suy ra mọi image đang chạy trên VPS đều tương thích. Image rollback không phải database rollback.

Một test live-provider vẫn được skip theo mặc định; không có paid model request trong CI này.
Mocks kiểm tra Shuffle/Telegram, TheHive/VirusTotal và callback security; CI container dùng mock LLM
và external integrations tắt. Các kết quả này không chứng minh workflow Telegram hay production E2E đã đạt.

<details>
<summary><strong>Lệnh chạy kiểm tra</strong></summary>

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src scripts tests integrations
.\.venv\Scripts\python.exe -m ruff format --check src scripts tests integrations
# Trong frontend:
npm run typecheck
npm run lint
npm run build
npm run test:e2e
```

</details>

Browser test dùng Chrome có sẵn trên Windows hoặc Playwright Chromium; Linux chạy
`npx playwright install --with-deps chromium` trong frontend trước browser test.
Test tạo DB riêng, đi qua HTTP thật, worker process riêng và SQLite thật, nhưng dùng mock AI/dry-run;
không gửi Telegram, chạy SSH thật hoặc tiêu tiền cloud API. Live integration chưa được bật tự động.

<a id="capstone1-demos"></a>

## Capstone 1 — Live Demonstrations

**Evidence before action.** Three selected laboratory demonstrations of AgentSOC, an
LLM-assisted pipeline for security incident analysis and response, by **C1NE.05**
for **Capstone Project 1, Duy Tan University**.

AgentSOC complements Wazuh. Its LLM assessments reflect available evidence and may
remain uncertain. Every firewall response requires explicit human authorization
and server-side policy validation; a pfSense lease bounds temporary containment.

<details>
<summary><strong>DEMO 01 — Web-Approved Containment</strong></summary>

https://github.com/user-attachments/assets/a8bf7dc3-b098-40f9-8302-28e90ef4f489

Firewall log detection and Wazuh alert processing lead to an AgentSOC investigation,
explicit approval through the Web interface, temporary pfSense containment, and
automatic recovery after lease expiry.

- **Capabilities:** evidence-grounded investigation, manual analyst review,
  authorized containment, lease tracking and runtime removal verification.
- **Observed outcome:** the traffic terminal changes from connected to failed and
  back to connected; the console later reports **Runtime removal verified** and
  runtime table membership **absent**. The shown lease is one minute. The separate
  terminal probe supplies traffic evidence; the console does not claim an automated
  independent traffic check.
- **Full-quality download:** [DEMO-01-Web-Approval.mp4](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/DEMO-01-Web-Approval.mp4).

<details>
<summary><strong>DEMO 02 — Telegram-Approved Containment</strong></summary>

https://github.com/user-attachments/assets/17cdd0f4-ab1a-4cfe-9bff-48f8fc06a8fd

Snort network activity detection is processed through Wazuh and AgentSOC. A human
operator reviews the evidence and explicitly approves temporary firewall enforcement
through Telegram, followed by verified traffic recovery.

- **Capabilities:** network evidence correlation, shared Web/Telegram investigation,
  remote human approval, temporary pfSense enforcement and expiry recovery.
- **Observed outcome:** Snort rule **100102** records an RDP connection attempt;
  the subsequent TCP/3389 probe shows a run of failed connections and then sustained
  successful connections. The recording reports 15 consecutive failures and 21
  successes after recovery. RDP connection activity alone is **not confirmation of
  brute force or lateral movement**.
- **Full-quality download:** [DEMO-02-Telegram-Approval.mp4](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/DEMO-02-Telegram-Approval.mp4).

<details>
<summary><strong>DEMO 03 — Evidence-Driven Endpoint Investigation</strong></summary>

https://github.com/user-attachments/assets/1e6b225b-9a40-41b7-9ad7-c2659f5ff8eb

Windows PowerShell EncodedCommand activity produces Sysmon telemetry and Wazuh
alerts. AgentSOC investigates the available evidence and safely handles uncertainty
without an unauthorized firewall block.

- **Capabilities:** host evidence investigation, evidence citations, cautious LLM
  assessment, Web/Telegram review and response safety verification.
- **Observed outcome:** the earlier GUI case concerns a PowerShell script-policy
  file alert; the later terminal verification examines a **distinct rerun** with
  Wazuh rule **92057** for a PowerShell process executing an encoded command. Its
  final result shows `INVESTIGATION_FINISHED: YES`, `CASE_FIREWALL_LEASES: 0` and
  `UNAUTHORIZED_FIREWALL_RESPONSE: NONE`. These views must not be treated as the
  same incident. Suspicious PowerShell behavior does **not** establish real malware
  execution or a confirmed compromise.
- **Full-quality download:** [DEMO-03-Endpoint-Investigation.mp4](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/DEMO-03-Endpoint-Investigation.mp4).

</details>

</details>

</details>

[Download all three demos (ZIP)](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/AgentSOC-Capstone1-Demos.zip) · [GitHub Release](https://github.com/boi1707/AgentSOC/releases/tag/capstone1-demos) ·
[Evidence timestamps and publication notes](docs/demos/README.md)

The three selected laboratory demonstration objectives were achieved. These
recordings do not establish completion of extended acceptance scenarios or
statistical benchmarks, enterprise readiness, guaranteed AI accuracy, or measured
performance improvements. The existing local mock/dry-run setup remains a separate
workflow from these recorded laboratory sessions.

Publication copies conceal linking credentials and unrelated private information.
Use the native players above to watch without downloading. The explicit full-quality
download links remain available. Playback and publication details are recorded in the
[README playback audit](docs/demos/PLAYBACK_VALIDATION.md).

<a id="limitations"></a>

## Limitations and Capstone 2 Roadmap

Chưa đo RAM/CPU/throughput trên VPS đang chạy Wazuh, độ chính xác bằng nhãn thật hay chi phí model
thật. Không dùng số mock làm số liệu đồ án. SQLite hiện dành cho một workspace; chưa SSO,
multi-tenant hoặc audit chống sửa. Docker/CI cách ly và ba demo lab có phạm vi khác nhau;
một recording không chứng nhận mọi kết nối VPS/Wazuh/LLM/Telegram hoặc mọi tình huống lỗi.
Thông báo có acknowledgement không rõ vẫn có thể bị trùng; không cam kết exactly-once
physical delivery. Không bật SSH/pfSense hoặc deploy VPS tự động; không publish datastore.

### Capstone 2 priorities — proposed validation work

- Build a labeled evaluation set and report detection/assessment quality with
  reproducible methods, uncertainty and failure cases.
- Measure resource consumption, throughput, retention and real provider costs on
  an identified deployment rather than extrapolating from mocks.
- Extend independent acceptance to duplicate confirmation, restart/reboot,
  certificate failure, unrelated PF membership, delayed notifications and rollback.
- Assess storage and operator-access requirements before proposing multi-workspace,
  stronger audit integrity or identity-management changes.

These are future priorities derived from documented limitations, not completed
features, benchmark results or a production-readiness claim.

<a id="documentation"></a>

## Documentation, Contributors, and Credits

- [Assistant grounding fix: chẩn đoán placeholder, retry, kiểm thử và rollout/rollback](docs/ASSISTANT_GROUNDING_FIX.md)
- [Focused fallback: prompt retry khác biệt, tóm tắt chung Web/Telegram và CI](docs/ASSISTANT_FOCUSED_FALLBACK.md)
- [Nâng cấp AI Assistant, EN/VI, approval và security design](docs/UPGRADE_AI_ASSISTANT.md)
- [Deployment readiness, CI evidence, migration và rollback runbook](docs/DEPLOYMENT_READINESS.md)
- [Shuffle/Telegram: hướng dẫn workflow từng node, trust và delivery](integrations/shuffle/WORKFLOWS.md)
- [Vận hành, Docker, local development, API và cấu hình](docs/OPERATIONS.md)
- [Tích hợp TheHive, Shuffle, VirusTotal](docs/integrations.vi.md)
- [Wazuh Indexer: truy xuất ngữ cảnh Sysmon theo phạm vi](docs/WAZUH_EVIDENCE_RETRIEVAL.md)
- [Kết quả kiểm thử tích hợp và phạm vi xác minh](docs/validation-integrations.md)
- [Kiến trúc và trạng thái](docs/ARCHITECTURE.md)
- [Khảo sát AgentSOC/AiSOC, SHA và license](docs/ARCHITECTURE_COMPARISON.md)
- [Triển khai cùng hạ tầng hiện hữu](docs/DEPLOYMENT.md)
- [Ứng phó tự động theo chính sách lab, nghiệm thu và rollback](docs/AUTOMATIC_RESPONSE.md)
- [Migration, backup, rollback và tương thích](docs/UPGRADE.md)
- [Phạm vi nghiệm thu](docs/IMPLEMENTATION.md)
- [Kết quả kiểm thử local và các mục chưa xác minh](docs/VALIDATION.md)

- [Current Copilot, live response and lifecycle rollout](docs/UNIFIED_LIVE_RESPONSE_UX.md)
- [Revision-specific response validation](docs/UNIFIED_LIVE_RESPONSE_VALIDATION.md)
- [Recording evidence, privacy redactions and media checksums](docs/demos/README.md)
- [README playback verification and capability audit](docs/demos/PLAYBACK_VALIDATION.md)

### Contributors and credits

**C1NE.05 — Capstone Project 1, Duy Tan University.** Individual authorship is
recorded in the [Git history and contributors](https://github.com/boi1707/AgentSOC/graphs/contributors).
Wazuh, Snort, Sysmon, pfSense, WireGuard, TheHive, VirusTotal, Shuffle, Telegram and
the configured model provider retain their respective authorship and licensing.
See [architecture comparison and provenance](docs/ARCHITECTURE_COMPARISON.md).
License của dependencies được giữ tại `/THIRD_PARTY_NOTICES.txt` trong console build.
