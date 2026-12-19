# حالة UAO

آخر تحديث: 2026-12-19

## الخلاصة

بُني أول Walking Skeleton تنفيذي ودُفع إلى مستودع GitHub `uvvvuy/uao` على فرع `main`. ثم دُفعت شريحة الحالة الدائمة والاستئناف في SQLite حتى commit `332c2059eeb1b8bca5757b01c46c172b3cc2cf45`. بعدها بُنيت شريحة تحقق JSON Schema وخط اعتماد inbox ثم قياس مرجعي محلي، ودُفعت دفعة مجمعة حتى commit `151ef08a62977b00775bfa8e9bc74f96e9bcf48e`. ثم بُنيت محليًا — دون دفع بعد — شريحة المحولات الشاملة ومنسق DAG وإثبات الحجم وسيناريو القبول، وبعدها شريحة الأسرار والهوية والعزل والموصلات القالبية ومخطط الأهداف والتشغيل، ثم شريحة الخدمة المحلية الموقعة والواجهة العربية والعمال متعددي العمليات واكتشاف المشاريع المجهولة وتقييم الجودة، ثم إصدار محلي مصلّب 0.2.0 (TLS/RBAC ومرساة تدقيق وسلسلة إمداد وفوضى/حمل وحزمة إصدار)، ثم 0.3.0 بروتوكول توزيع متعدد العقد مختبر بعمليات ومنافذ منفصلة على مضيف واحد (عقد موقعة وتجزئة وحصص مزود ومحول حاوية اختياري).

## ما اكتمل

- حزمة Python 3.11+ بالمكتبة القياسية فقط، ببنية `src/uao` و`tests`.
- كيانات v0.4 منفصلة وقواعد عدّ عند مستوى Component+version فقط.
- دورة حياة `DISCOVERED -> QUARANTINED -> INSPECTED -> TESTED -> APPROVED -> ENABLED` بمنع القفزات.
- Context Pack وغلاف وظيفي يبدّلان العمليات والسياسة حول النواة نفسها.
- تفويض مضيّق لا يوسّع الأب، مع انتهاء صلاحية وحد استدعاءات وعمق.
- سياسة Fail Closed، وموافقة مرتبطة ببصمة canonical وتُستهلك مرة واحدة مع منع الموافقة الذاتية.
- Tool Gateway وحده ينفذ، مع قصد قبل الأثر وidempotency وسجل تدقيق Hash Chain محجوب الأسرار.
- وكيل تجريبي وأداة قراءة وأداة كتابة قابلة للتراجع عبر البوابة فقط.
- `capabilities/inbox/` مع اكتشاف JSON/YAML وحجر دون تنفيذ كود وارد أو تفعيل تلقائي.
- `unknown_outcome` ومصالحة بدليل تمنع إعادة التنفيذ الأعمى.
- CLI: `demo` و`demo --state` و`status --state` و`benchmark` و`validate-manifest` و`validate-contract` و`list-contracts` و`list-capabilities` و`scan-inbox` و`inbox scan/status/inspect/test/approve/enable/reject` مع رسائل عربية.
- مدقق JSON Schema بالمكتبة القياسية فقط للعقود الثلاثة عشر: `$ref` محلية، أنواع وenum/const وحدود وأنماط وتنسيقات date-time/uri وغيرها، `allOf/anyOf/oneOf/not/if-then-else`، وأخطاء بمسار الحقل؛ الكلمات غير المدعومة والمراجع الخارجية تُرفض fail-closed.
- تحقق دلالي للبيانات: منع الاعتماد الذاتي المعلن، التشغيل بلا عزل، الشبكة المفتوحة، wildcard/admin، الأسرار الخام وتسليمها عبر البيئة، SSRF، shell entrypoints، والآثار الخطيرة بموافقة ضعيفة أو idempotency مجهولة؛ المخاطر العالية تتطلب توقيعًا وSBOM.
- خط inbox كامل: اكتشاف ← حجر ← فحص ← اختبار عقد ثابت دون تنفيذ ← اعتماد من مختلف عن المقدّم ← تفعيل منفصل، مع منع القفز وإعادة التحقق عند كل بوابة وسجل أحداث مؤرخ دائم في SQLite.
- قياس مرجعي محلي أولي بالمكتبة القياسية فقط (`src/uao/benchmark.py`): خمس مهام ثابتة (قراءة عبر البوابة، كتابة قابلة للتراجع بموافقة مع تراجع فعلي، replay دون أثر مكرر، رفض سياسة/تفويض، تحقق ثابت من العقود الثلاثة عشر وبيان inbox) على حالة SQLite مؤقتة افتراضيًا أو `--state` صريحة، بزمن متوسط/p50/p95/أقصى ونجاح ومحاولات بوابة وأحداث تدقيق وحجم قاعدة لكل مهمة وللمجموع، وتقرير JSON وملخص عربي، وحد تكرار 1–50 داخل ميزانية التفويض التجريبية. «التكلفة» مؤشرات موارد محلية فقط.
- أمثلة صالحة للعقود الثلاثة عشر و14 مثالًا غير صالح في `examples/contracts/`، وبيانات مثال كاملة بعقد v0.4.
- مخزن SQLite (انظر إصدار المخطط الحالي أدناه) وقفل كاتب واحد وWAL ومزامنة كاملة، يحفظ القدرات ودورة حياتها والتفويضات والموافقات والمحاولات والنتائج ومنع التكرار والتدقيق والمصالحة وملاحظات الـdemo.
- حجز ذري قبل الأثر لقصد التنفيذ ومفتاح idempotency واستهلاك الموافقة وميزانية التفويض وحدث التدقيق؛ وتسجيل ذري للنتيجة أو الفشل أو النتيجة المجهولة مع التدقيق وحالة المصالحة.
- استرداد عند إعادة الفتح: `prepared/running` تصبح `unknown_outcome` مع حالة مصالحة، ولا تُعاد إعادة الإرسال؛ والمكتمل يُعاد replay دون أثر مكرر.
- رفض fail-closed لقاعدة تالفة أو مخطط غير مدعوم أو سلسلة تدقيق معبث بها أو كاتب ثانٍ حي.
- عقود v0.4 الثلاثة عشر منسوخة دون تغيير في `docs/contracts/` (تم التحقق بالمقارنة ملفًا ملفًا).
- README عربي و`docs/ARCHITECTURE.md` و`docs/SECURITY.md` و`docs/ROADMAP.md`.
- Adapter SDK شامل (`src/uao/adapters.py`): callable وsubprocess مقيد وHTTP محمي من SSRF ومصدر بيانات للقراءة ونموذج/وكيل ومهام بشرية/شركة بدليل، كلها عبر البوابة، مع كتالوج اكتشاف بمجموعة صغيرة وصحة/تكلفة/جودة وتغذية راجعة.
- منسق DAG (`src/uao/orchestrator.py`): اعتماديات وقوالب، توازٍ محدود، قفل كتابة لكل مورد، retry بتبديل قدرة، timeout كنتيجة مجهولة، إلغاء، تعويض عكسي، سياق لكل مهمة، حفظ واستئناف SQLite دون أثر مكرر، انتظار بشري/موافقة.
- إثبات حجم محلي (`src/uao/scale.py`) وسيناريو قبول شامل (`src/uao/scenarios.py`) وCLI عربي: `capabilities` و`plan-demo` و`plan-status` و`scale-test`.
- مخزن SQLite بإصدار مخطط 3 (ترحيل إضافي من 1/2): خطط ومهام تنسيق ومهام بشرية وصحة قدرات وnonces موقعة وأحداث webhook وتشغيل، وأمان خيوط للبوابة والتدقيق والمخزن.
- Secret Broker محلي (`src/uao/vault.py`): خزنة مشفرة 0600، مراجع `secret://` فقط، منح مقيدة بقدرة/عملية/فاعل/مدة/استخدامات، إبطال وتدوير، حقن لحظي header/env وحجب من النتائج والأخطاء والتدقيق.
- هوية HMAC-SHA256 موقعة: أغلفة بغرض وانتهاء وnonce أحادي دائم، موافقة موقعة بفصل واجبات وإكمال بشري موقّع من المسند إليه.
- عزل أقوى (`src/uao/isolation.py`): حدود موارد ومهلة وإخراج وسجن مجلد وبيئة دنيا للـsubprocess؛ HTTP allowlist أصل/مسار/طريقة وفحص DNS/SSRF ورفض redirects وسقوف.
- موصلات قالبية (`src/uao/connectors.py`): OpenAI-compatible وMCP subprocess/HTTP وWebhook موقّع صادر/وارد وقناة مهام شركة HTTP، مختبرة على خوادم محلية فقط وعبر البوابة عند التسجيل.
- مخطط أهداف (`src/uao/planner.py`): هدف منظم وقوالب سياق إلى DAG مراجع ببدائل وتقدير وموافقات وميزانيات استدعاء/تكلفة/زمن منفذة في المنسق.
- تشغيل (`src/uao/ops.py`): نسخ احتياطي/استعادة ببصمة وتحقق تدقيق، صحة ومقاييس وتنبيهات محلية، تقرير بوابة JSON، وCLI عربي `goal-review/vault/backup/restore/health/gate-report`.
- خدمة API محلية موقعة (`src/uao/service.py`): هوية HMAC بأدوار viewer/operator/human/company/admin، nonce أحادي ونافذة زمن وحد حجم/معدل/مهلة؛ هدف/مراجعة/تنفيذ sync أو طابور/حالة/إلغاء، قدرات، مهام بشرية/شركات من المسند إليه فقط وبدليل عبر البوابة، موافقات، صحة/مقاييس، وردود محجوبة الأسرار. واجهة ويب عربية RTL لغير التقني من الخدمة نفسها توقّع في المتصفح.
- عمال متعددو العمليات على مضيف واحد (`src/uao/workers.py`): طابور SQLite WAL دائم منفصل عن حالة النواة، lease وheartbeat وfencing token، إدراج وآثار idempotent، إلغاء يطرد العامل، واختبار قتل عامل حقيقي أثناء مهمة واستردادها دون أثر مكرر.
- اكتشاف مشروع مجهول (`src/uao/discovery.py`): فحص ثابت بلا تنفيذ/استيراد/تثبيت يتعرف على Python/Node/CLI/HTTP/OpenAPI/MCP، ويولّد manifest وadapter مسودة وSBOM أوليًا وتقرير مخاطر/ترخيص في حجر 0600؛ لا اعتماد/تفعيل تلقائي.
- تقييم جودة (`src/uao/evaluation.py`): 14 حالة ذهبية/عدائية عبر المخطط والمنسق والبوابة تقيس النجاح والزمن وتكلفة الموارد والرفض الصحيح والهلوسة التشغيلية والبدائل وreplay، مع فحص بوابة مدمج.
- حزم وتشغيل: entrypoints `uao` و`uao-serve`، إعدادات بيئة آمنة (هويات من env أو ملف 0600)، `scripts/run-local.sh` و`scripts/worker.sh`، ودليل مستخدم عربي `docs/USER_GUIDE_AR.md`.
- تصليب خدمة 0.2.0: TLS بشهادة/مفتاح محليين وmTLS اختياري ورفض ربط غير محلي دون TLS ومفاتيح ضعيفة وأدوار مجهولة، ترويسات أمن وCORS مغلق افتراضيًا، RBAC أدق viewer/operator/approver/admin/human/company بلا انتحال مهام بشرية.
- مرساة تدقيق خارجية موقعة HMAC (`src/uao/audit_anchor.py`): سلسلة مراسٍ وتدوير/أرشفة gzip ببيان موقّع وكشف عبث/حذف/استبدال/تراجع، وCLI `anchor keygen/create/verify/rotate`.
- سلسلة إمداد دون شبكة (`src/uao/supply_chain.py`): SBOM CycloneDX 1.5/SPDX 2.3 وسياسة تراخيص وبيان بصمات موقّع وثغرات محلية وقرار حجر، وCLI `supply-chain`.
- فوضى وحمل (`src/uao/chaos.py`): 9 سيناريوهات قتل عامل وقفل/امتلاء قاعدة وتسرب أسرار وحقن وSSRF وreplay وتعارض موارد وطابور طويل، وCLI `chaos`.
- حزمة إصدار 0.2.0: `Dockerfile`/`compose.yaml` اختياريان و`deploy/systemd/` و`deploy/config/` و`CHANGELOG.md` وفحص واحد `scripts/release-check.sh` / `uao release-check`.
- عنقود متعدد العقد 0.3.0 (`src/uao/cluster.py`): منسق SQLite WAL خاص، سجل عقد بهوية HMAC مهيأة (تسجيل/heartbeat/قدرات/موارد/صحة/إصدار) وإخراج ميت وإعادة جدولة، عامل بعيد HTTP(S) موقّع بـlease/fencing/epoch ونتائج وأدلة ومنع replay/انتحال/نتيجة منتهية، تنفيذ عبر بوابة العامل المحلية، تجزئة tenant/deployment بمالك واحد (rendezvous) وعزل قسم fail-closed وشفاء بمصالحة، آثار مرة واحدة، تدقيق عنقود بسلسلة بصمات، وCLI `cluster serve/worker/submit/status/test/container-check`.
- حصص وأسعار مزود في العنقود: مال micro/استدعاءات/زمن لكل مستأجر/مزود/قدرة، فحص شامل للمعلَّق عند الإرسال وحجز ذري عند المطالبة وتسوية وعدّادات دائمة وإيقاف قبل التجاوز، دون مفاتيح حقيقية.
- محول حاوية اختياري (`src/uao/container.py`): اكتشاف docker/podman ورفض صريح عند الغياب، بلا شبكة افتراضيًا وread-only وإسقاط قدرات وno-new-privileges وحدود موارد وملفات/بيئة allowlist وصورة من المشغّل؛ لا اعتماد للاختبارات على وجوده (غير موجود على مضيف التحقق).

## نتائج التحقق الفعلية

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
# Includes: 100 approved tasks across 20 close/reopen cycles with replay
# checks, and a real child-process kill during a handler followed by
# unknown_outcome recovery without re-dispatch.

PYTHONPATH=src python3 -m uao demo
# agents=1, tools=2, components ENABLED=3, operations=4
# audit_events=5, audit_chain_valid=true, read replay without duplicate effect=true

PYTHONPATH=src python3 -m uao demo --state /tmp/uao-state.db
PYTHONPATH=src python3 -m uao demo --state /tmp/uao-state.db
# second run: read_replayed=true, write_replayed=true, demo_notes=2,
# attempts=2 succeeded, approvals consumed=1, audit_chain_valid=true

PYTHONPATH=src python3 -m uao status --state /tmp/uao-state.db
# schema_version=3, attempts succeeded=2, audit_chain_valid=true

PYTHONPATH=src python3 -m uao list-capabilities
PYTHONPATH=src python3 -m uao list-contracts
PYTHONPATH=src python3 -m uao validate-manifest capabilities/inbox/example-text-normalizer.yaml
PYTHONPATH=src python3 -m uao scan-inbox
PYTHONPATH=src python3 -m uao inbox scan --state /tmp/uao-inbox.db --submitted-by submitter-1
PYTHONPATH=src python3 -m uao inbox status --state /tmp/uao-inbox.db
# QUARANTINED, allowed_next_states=[INSPECTED, REJECTED], Arabic next step shown
```

```bash
PYTHONPATH=src python3 -m uao benchmark --iterations 20
# 100/100 reference tasks succeeded (20 per task), wall 310.2 ms
# p50/p95 ms: read 1.43/1.72, approved write+rollback 3.59/3.94,
# replay 0.27/0.31, policy denial 0.37/0.43, contract+inbox 9.56/10.11
# audit_chain_valid=true, SQLite 417792 bytes (growth 208896)
# Local resource indicators only; monetary cost not measured.
# Numbers are from this machine (Python 3.12.3) on 2026-12-18 and will vary;
# they are not a scale proof and do not close S0-013.
```

بيئة التحقق: Python 3.12.3 محليًا؛ الكود يستهدف 3.11+.

## حدود الشريحة

- الحالة الدائمة محلية أحادية الكاتب في SQLite غير المشفرة؛ لا كتابة متزامنة متعددة العمليات ولا تجزئة/اتساق موزع. النسخ الاحتياطي محلي ويحتاج حفظًا خارج الجهاز.
- اختبار 100 مهمة و20 إعادة فتح وقتل عملية حقيقي نجح محليًا، والقياس المرجعي يقيس زمن وموارد محلية، لكن هذا ليس إغلاق S0-013 الكامل: لا مراجعة مستقلة خارجيًا، ولا تكلفة مالية/مزود، ولا حمل إنتاجي موزع.
- الموصلات قالبية مختبرة على خوادم محلية فقط؛ لا مزود حقيقي بمفاتيح وحصص مالية، ولا عزل microVM، ولا تخطيط لغوي ذاتي. الخدمة/الواجهة على مضيف واحد مع TLS محلي اختياري وبلا IdP. بروتوكول العنقود مختبر بعمليات ومنافذ منفصلة على مضيف واحد فقط: المنسق كاتب واحد بلا إجماع ولا قاعدة موزعة ولا شبكة/أجهزة حقيقية، ومحول الحاوية غير مختبر بتنفيذ فعلي لغياب docker/podman على مضيف التحقق.
- الخزنة والهوية ومرساة التدقيق محلية HMAC: ليست KMS/HSM/IdP ولا مفاتيح عامة/سجل شفافية؛ كشف الحذف/الاستبدال/التراجع مشروط بحفظ مفتاح المرساة ومراسيها خارج متناول كاتب القاعدة، والأفضل خارج الجهاز.
- فحص manifest عقدي ودلالي ثابت؛ لا تنفيذ Sandbox للوارد. الترخيص/SBOM/الثغرات محلية دون شبكة وبجودة البيانات المدخلة؛ لا قاعدة ثغرات حية ولا توقيع عام بعد.
- مدقق JSON Schema يغطي كلمات العقود الحالية والكلمات الشائعة المجاورة، لكنه ليس تنفيذًا معتمدًا كاملًا لكل مواصفة draft 2020-12؛ الكلمات غير المدعومة تُرفض بدل تجاهلها.
- إثبات الحجم محلي في عملية واحدة فقط (انظر أرقام scale-test أدناه)؛ لا إنتاج موزع ولا إغلاق لبوابات v0.4 الإنتاجية ولا S0-013 كاملًا.

## حالة git

- المستودع البعيد: `uvvvuy/uao`، والفرع الرئيسي `main`.
- أحدث commit مدفوع معروف: `e6ec5ffabce75da24541494f254cd81f3e1cfd19`؛ عمل التصليب 0.4.0 مدفوع دفعة مجمعة واحدة.
- نسخة العمل المحلية في `~/workspace/projects/uao`؛ شرائح المحولات/المنسق/الحجم والأسرار/الهوية/العزل/الموصلات/المخطط/التشغيل والخدمة/الواجهة/العمال/الاكتشاف/التقييم وإصدار 0.2.0 المصلّب وبروتوكول العنقود 0.3.0 مدفوعة إلى GitHub دفعة مجمعة واحدة.

## الخطوة التالية

1. ربط مزود حقيقي واحد محدود بمفتاح خارجي وحصة وتكلفة مقاسة وحد معدل، فوق حصص العنقود.
2. نقل العنقود إلى أجهزة وشبكة حقيقية مع قاعدة موزعة/إجماع وKMS/HSM وIdP وحفظ مراسٍ/نسخ خارج الجهاز وتوقيع عام.
3. Sandbox حاويات/microVM فعلي بصور موقعة وفحص خارجي.
4. حمل ممثل ومراجعة بوابة مستقلة قبل ادعاء إغلاق S0-013 أو أي بوابة إنتاجية.

## أرقام الشريحة الشاملة (تشغيل فعلي 2026-12-18)

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -q

PYTHONPATH=src python3 -m uao plan-demo --state /tmp/uao-universal.db
# first=waiting (company task), company=succeeded, final=succeeded
# 9 tasks: data/algorithm/model/agent/http/code/company/workflow/final-note
# audit_events=30, audit_chain_valid=true, schema_version=3

PYTHONPATH=src python3 -m uao scale-test
# registered=2100 (agents=1000, tools=1000, others=100)
# approved=2100, enabled=2100, active=146, max_concurrent=27
# discovery shortlist=5 of 1000 tools
# tasks 450/500 succeeded, 50 failed = 50 injected failures
# register 225.5ms, run 2446.3ms, task p95 66.191ms
# audit_events=1100, chain valid, peak RSS ~40.6MB
# Local single-process proof only; not distributed production.
```

## أرقام شريحة الأسرار/الموصلات/التشغيل (تشغيل فعلي 2026-12-18)

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -q

PYTHONPATH=src python3 -m uao goal-review /tmp/uao-goal.json
# executable=true, estimated_calls=2, estimated_cost_units=2.0

PYTHONPATH=src python3 -m uao vault put/list --vault /tmp/uao-vault.json ...
# secret stored encrypted; raw value absent from vault file (grep count 0)

PYTHONPATH=src python3 -m uao backup --state /tmp/uao-universal.db --out /tmp/uao-backup.db
# schema_version=3, audit_events=30, audit_chain_valid=true, bytes=294912

PYTHONPATH=src python3 -m uao health --state /tmp/uao-universal.db
# healthy=true, alerts=[]

PYTHONPATH=src python3 -m uao gate-report --state /tmp/uao-universal.db
# scope=local-single-host; gaps include distributed/KMS/provider/sandbox
```


## أرقام شريحة الخدمة/العمال/الاكتشاف/التقييم (تشغيل فعلي 2026-12-18)

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -q
# Includes: signed API goal->queue->worker->company evidence->resume,
# auth/replay/role/body-size refusals, and a real worker process killed
# mid-job then recovered with exactly one recorded effect.

PYTHONPATH=src python3 -m uao evaluate
# 14/14 cases (golden 8/8, adversarial 6/6), correct rejection 5/5,
# operational hallucination injected 1/9 claims, detected 1/1, undetected 0,
# p50 ~5.3ms, p95 ~29ms, local cost 19.0 resource units, audit valid.

PYTHONPATH=src python3 -m uao discover . --quarantine /tmp/uao-quarantine
# quarantined_draft; manifest/adapter_draft/discovery_report/sbom written 0600;
# manifest errors remain for undeclared SPDX license / unsigned high risk.

scripts/run-local.sh   # with UAO_API_IDENTITIES set; UI at /ui
scripts/worker.sh      # one worker process; run several on this host

PYTHONPATH=src python3 -m uao demo
PYTHONPATH=src python3 -m uao plan-demo --state /tmp/uao-svc-plan.db
# final=succeeded, audit_events=30, audit_chain_valid=true

PYTHONPATH=src python3 -m uao benchmark --iterations 20
# 100/100 reference tasks, wall 307.6ms, audit_chain_valid=true

PYTHONPATH=src python3 -m uao scale-test
# registered/approved/enabled=2100 (agents=1000, tools=1000, others=100),
# active=168, max_concurrent=22, shortlist=5/1000,
# tasks 450/500 succeeded with 50 injected failures, audit valid,
# peak RSS ~41.0MB. Local single-process proof only.
```


## أرقام إصدار 0.2.0 المصلّب (تشغيل فعلي 2026-12-18)

```bash
scripts/release-check.sh --out /tmp/uao-release-0.2.0.json
# فحص إصدار UAO 0.2.0 المحلي: ناجح
#   undetected hallucinations 0, p95 23.6ms
# scale: registered/approved/enabled=2100 (1000 agents + 1000 tools + 100),
#   active=160, max_concurrent=29, tasks 450/500 (50 injected failures),
#   audit_events=1100 chain valid, peak RSS 42.5MB
# benchmark: 100/100 reference tasks, wall 308ms, audit valid
# chaos/load: 9/9 scenarios; queue load 240 jobs, enqueue p95/p99
#   1.19/54.2ms, completion p95/p99 128.9/141.2ms, max depth 110;
#   scenario p95/p99 1363.8ms (worker-kill recovery dominates)
# gate report: audit/unit/benchmark/scale/acceptance all pass;
#   gaps remain distributed/provider/container/KMS-IdP/off-host/production gates
```

حدود الإصدار: محلي على مضيف واحد؛ لا إنتاج موزع ولا مزود حقيقي
بمفاتيح ولا KMS/HSM/IdP ولا عزل حاويات/microVM ولا إغلاق S0-013
أو بوابات إنتاج 100/500/1000+. مرساة التدقيق وسلسلة الإمداد
محليتان HMAC/بيانات محلية، وحمايتهما مشروطة بحفظ خارجي فعلي.

## أرقام بروتوكول العنقود 0.3.0 (تشغيل فعلي 2026-12-18)

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -q

PYTHONPATH=src python3 -m uao cluster test --tasks 60 --nodes 3
# 3 worker processes, killed node rescheduled, effect exactly once,
# load 60/60, latency p50 303.4ms p95 405.1ms p99 410.6ms,
# partition isolation fail-closed + heal, quota stop-before-exceed,
# task_counts succeeded=64, cluster audit 277 events chain valid,
# elapsed 7049ms. Separate processes/ports on one host only.

PYTHONPATH=src python3 -m uao cluster container-check
# available=false on the verification host (no docker/podman);
# container execution refuses explicitly, no silent fallback.
```

حدود: لا إنتاج عبر أجهزة ولا إجماع ولا قاعدة موزعة؛ المنسق كاتب
واحد، والهوية HMAC محلية بلا KMS/HSM/IdP، والحصص بأسعار مُعدّة
محليًا بلا مزود حقيقي، والحاوية غير منفذة فعليًا على هذا المضيف.

```bash
scripts/release-check.sh --out /tmp/uao-release-0.3.0.json
# فحص إصدار UAO 0.3.0 المحلي: ناجح
# benchmark ok; chaos 9/9; cluster 24/24 tasks p95 224.9ms; gate ok.
```

## المراجعة النقدية الأخيرة والإصلاح (2026-12-18، محلي فقط)

رُوجع المشروع كمهاجم ومراجع إنتاج (تجاوز بوابة/سياسة/موافقة، تسرب أسرار، replay، أثر مكرر، split-brain، SSRF، حقن سياق/وصف أدوات، انتحال بشر/شركات، حدود موارد، أخطاء صامتة، ادعاءات وثائق). وُجدت عيوب خطيرة حقيقية وأُصلحت محليًا مع اختبارات انحدار (`tests/test_audit_core.py` و`tests/test_audit_execution.py` و`tests/test_audit_cli_release.py` و`tests/test_audit_release.py`)، دون commit أو push.

أخطر ما أُصلح: موافقة لا ترتبط بقيم الأسرار؛ منح خزنة غير موقعة؛ inbox يسقط الموافقة المزدوجة ويقبل هويات مخترعة؛ منح أطفال تتجاوز الأب؛ مطابقة موارد prefixية؛ nonce خدمة في الذاكرة؛ Stored XSS؛ سلطة من وسائط MCP/النموذج/البشري؛ تصادم نطاق أثر عبر المستأجرين؛ reap/heal قبل انتهاء lease؛ حصص ذاتية التقرير؛ حقن كود في مسودة محول الاكتشاف؛ بوابات إصدار خضراء كاذبة؛ سلسلة إمداد فارغة = سماح؛ استعادة بلا بيان بصمة تدّعي التحقق.

### أرقام فعلية من `release-check` الكامل (2026-12-18)
- الاختبارات الآلية: **327 ناجحة** (~94 ثانية).
- التقييم الذهبي/العدائي: **14/14**، رفض صحيح 5/5، هلوسة مكشوفة 1/1.
- الحجم المحلي: **2100 مكوّن** (1000 وكيل + 1000 أداة + 100 أخرى)، **450/500** مهمة و50 فشلًا محقونًا عمدًا.
- القياس المرجعي: **100/100** مهمة.
- الفوضى والحمل: **9/9**.
- العنقود المحلي: **24/24** مهمة في فحص الإصدار (و60/60 بعد قتل عقدة في اختبار العنقود الأكبر سابقًا).
- تقرير البوابة: ناجح، و`release-check` كاملًا **أخضر** بكود خروج 0.

### ما بقي خارج الإثبات
لا إنتاج موزع، لا إجماع/قاعدة موزعة، لا أجهزة/شبكة حقيقية، لا مزودون بمفاتيح وحصص مالية، لا KMS/HSM/IdP، لا عزل حاويات/microVM منفذ على مضيف التحقق، ولا إغلاق S0-013. مصفوفة الاكتمال وخطة التشغيل لغير التقني في `README.md` و`docs/USER_GUIDE_AR.md`.

<!-- GENERATED:BEGIN -->
## أرقام فعلية (مولّدة آليًا — لا تُحرَّر يدويًا)

- التاريخ: 2026-12-18
- إصدار الحزمة (`__version__`): 0.4.0
- عدد اختبارات `tests/test_*.py` (عدّ AST، لا تشغيل): 388
- git HEAD: غير متاح
- البيئة: Python 3.12.3، Linux-7.0.0-58-generic-x86_64-with-glibc2.39، cpu_count=4
- release.json: غير موجود؛ الأرقام أعلاه من فحوصات خفيفة محلية فقط، وليست نتيجة release-check.
<!-- GENERATED:END -->
