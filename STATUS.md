# حالة UAO

آخر تحديث: 2026-12-18

## الخلاصة

بُني أول Walking Skeleton تنفيذي ودُفع إلى مستودع GitHub `uvvvuy/uao` على فرع `main`. ثم دُفعت شريحة الحالة الدائمة والاستئناف في SQLite حتى commit `332c2059eeb1b8bca5757b01c46c172b3cc2cf45`. بعدها بُنيت شريحة تحقق JSON Schema وخط اعتماد inbox ثم أُضيف إليها قياس مرجعي محلي أولي (`benchmark`)، ودُفعت كلها دفعة مجمعة واحدة.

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
- مخزن SQLite بإصدار مخطط 1 وقفل كاتب واحد وWAL ومزامنة كاملة، يحفظ القدرات ودورة حياتها والتفويضات والموافقات والمحاولات والنتائج ومنع التكرار والتدقيق والمصالحة وملاحظات الـdemo.
- حجز ذري قبل الأثر لقصد التنفيذ ومفتاح idempotency واستهلاك الموافقة وميزانية التفويض وحدث التدقيق؛ وتسجيل ذري للنتيجة أو الفشل أو النتيجة المجهولة مع التدقيق وحالة المصالحة.
- استرداد عند إعادة الفتح: `prepared/running` تصبح `unknown_outcome` مع حالة مصالحة، ولا تُعاد إعادة الإرسال؛ والمكتمل يُعاد replay دون أثر مكرر.
- رفض fail-closed لقاعدة تالفة أو مخطط غير مدعوم أو سلسلة تدقيق معبث بها أو كاتب ثانٍ حي.
- عقود v0.4 الثلاثة عشر منسوخة دون تغيير في `docs/contracts/` (تم التحقق بالمقارنة ملفًا ملفًا).
- README عربي و`docs/ARCHITECTURE.md` و`docs/SECURITY.md` و`docs/ROADMAP.md`.

## نتائج التحقق الفعلية

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
# Ran 66 tests — OK (55 prior + 11 benchmark)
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
# schema_version=1, attempts succeeded=2, audit_chain_valid=true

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
# 100/100 reference tasks succeeded (20 per task), wall 309.3 ms, setup 9.5 ms
# p50/p95 ms: read 1.32/1.46, approved write+rollback 3.26/3.84,
# replay 0.25/0.31, policy denial 0.33/0.70, contract+inbox 9.95/12.04
# gateway attempts=60, audit events=160, audit_chain_valid=true,
# SQLite 344064 bytes (growth 208896), notes remaining=1 (welcome only)
# Local resource indicators only: 3.09 wall-ms, 0.6 attempts, 1.6 audit
# events, 2088.96 growth-bytes per successful task; monetary cost not measured.
# Numbers are from this machine (Python 3.12.3) on 2026-12-18 and will vary;
# they are not a scale proof and do not close S0-013.
```

بيئة التحقق: Python 3.12.3 محليًا؛ الكود يستهدف 3.11+.

## حدود الشريحة

- الحالة الدائمة محلية أحادية الكاتب في SQLite؛ لا كتابة متزامنة متعددة العمليات، ولا تجزئة/اتساق موزع، ولا تشفير أو نسخ احتياطي تلقائي بعد.
- اختبار 100 مهمة و20 إعادة فتح وقتل عملية حقيقي نجح محليًا، والقياس المرجعي الأولي يقيس الآن زمن وموارد محلية لخمس مهام ثابتة، لكن هذا ليس إغلاق S0-013 الكامل: لا تقرير بوابة مستقل، ولا تكلفة مالية/مزود، ولا إثبات حجم، والمهام على وكيل تجريبي واحد وأداتين بلا شبكة أو موصلات حقيقية.
- لا شبكة ولا موصلات حقيقية ولا عزل ولا خزنة أسرار ولا واجهة مستخدم ولا نموذج لغوي.
- هويات محلية بلا مصادقة تشفيرية؛ التدقيق الدائم يكشف العبث بالسلسلة لكنه لا يمنع حذف قاعدة البيانات كلها أو استبدالها بنسخة أقدم.
- فحص manifest عقدي ودلالي ثابت؛ لا تنفيذ Sandbox ولا تحقق خارجي فعلي من الترخيص/SBOM/الثغرات/التوقيع بعد، وهويات المعتمِد محلية بلا مصادقة تشفيرية.
- مدقق JSON Schema يغطي كلمات العقود الحالية والكلمات الشائعة المجاورة، لكنه ليس تنفيذًا معتمدًا كاملًا لكل مواصفة draft 2020-12؛ الكلمات غير المدعومة تُرفض بدل تجاهلها.
- لا إثبات لأي حجم 100/500/1000+.

## حالة git

- المستودع البعيد: `uvvvuy/uao`، والفرع الرئيسي `main`.
- أحدث commit مدفوع معروف: `332c2059eeb1b8bca5757b01c46c172b3cc2cf45` لشريحة SQLite الدائمة.
- نسخة العمل المحلية في `~/workspace/projects/uao`؛ شريحة العقود وخط اعتماد inbox والقياس المرجعي مدفوعة إلى GitHub دفعة مجمعة واحدة.

## الخطوة التالية

1. التحقق من قراءة شريحة العقود وخط اعتماد inbox والقياس المرجعي من GitHub بعد الدفع.
2. أول موصل حقيقي محدود خلف البوابة واختبار Sandbox فعلي للقدرات الواردة.
3. توسيع المهام المرجعية وتقرير بوابة مستقل قبل ادعاء إغلاق S0-013؛ القياس الحالي أولي محلي فقط.
