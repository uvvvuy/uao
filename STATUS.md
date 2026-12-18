# حالة UAO

آخر تحديث: 2026-12-18

## الخلاصة

بُني أول Walking Skeleton تنفيذي ودُفع إلى مستودع GitHub `uvvvuy/uao` على فرع `main` في commit `756149a39dd01f79fa810bf3b1d6deef7e32e995`، بعد commit تهيئة من GitHub. ثم بُنيت محليًا شريحة الحالة الدائمة والاستئناف في SQLite؛ هذه الشريحة لم تُدفع بعد.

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
- CLI: `demo` و`demo --state` و`status --state` و`validate-manifest` و`list-capabilities` و`scan-inbox`.
- مخزن SQLite بإصدار مخطط 1 وقفل كاتب واحد وWAL ومزامنة كاملة، يحفظ القدرات ودورة حياتها والتفويضات والموافقات والمحاولات والنتائج ومنع التكرار والتدقيق والمصالحة وملاحظات الـdemo.
- حجز ذري قبل الأثر لقصد التنفيذ ومفتاح idempotency واستهلاك الموافقة وميزانية التفويض وحدث التدقيق؛ وتسجيل ذري للنتيجة أو الفشل أو النتيجة المجهولة مع التدقيق وحالة المصالحة.
- استرداد عند إعادة الفتح: `prepared/running` تصبح `unknown_outcome` مع حالة مصالحة، ولا تُعاد إعادة الإرسال؛ والمكتمل يُعاد replay دون أثر مكرر.
- رفض fail-closed لقاعدة تالفة أو مخطط غير مدعوم أو سلسلة تدقيق معبث بها أو كاتب ثانٍ حي.
- عقود v0.4 الثلاثة عشر منسوخة دون تغيير في `docs/contracts/` (تم التحقق بالمقارنة ملفًا ملفًا).
- README عربي و`docs/ARCHITECTURE.md` و`docs/SECURITY.md` و`docs/ROADMAP.md`.

## نتائج التحقق الفعلية

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
# Ran 35 tests — OK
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
PYTHONPATH=src python3 -m uao validate-manifest capabilities/inbox/example-text-normalizer.yaml
PYTHONPATH=src python3 -m uao scan-inbox
```

بيئة التحقق: Python 3.12.3 محليًا؛ الكود يستهدف 3.11+.

## حدود الشريحة

- الحالة الدائمة محلية أحادية الكاتب في SQLite؛ لا كتابة متزامنة متعددة العمليات، ولا تجزئة/اتساق موزع، ولا تشفير أو نسخ احتياطي تلقائي بعد.
- اختبار 100 مهمة و20 إعادة فتح وقتل عملية حقيقي نجح محليًا، لكنه ليس إغلاق S0-013 الكامل: لا مهام مرجعية ممثلة ولا قياس زمن/تكلفة كل نجاح ولا تقرير بوابة مستقل بعد.
- لا شبكة ولا موصلات حقيقية ولا عزل ولا خزنة أسرار ولا واجهة مستخدم ولا نموذج لغوي.
- هويات محلية بلا مصادقة تشفيرية؛ التدقيق الدائم يكشف العبث بالسلسلة لكنه لا يمنع حذف قاعدة البيانات كلها أو استبدالها بنسخة أقدم.
- فحص manifest هيكلي؛ لا ترخيص/SBOM/ثغرات/توقيع بعد.
- لا إثبات لأي حجم 100/500/1000+.

## حالة git

- المستودع البعيد: `uvvvuy/uao`، والفرع الرئيسي `main`.
- أول commit للمشروع: `756149a39dd01f79fa810bf3b1d6deef7e32e995` بعنوان `feat: add UAO walking skeleton`.
- نسخة العمل المحلية في `~/workspace/projects/uao`؛ شريحة SQLite الحالية غير مدفوعة بعد وتنتظر مراجعة جود ودفعها عبر موصل Muse.

## الخطوة التالية

1. مراجعة شريحة SQLite ودفعها إلى GitHub ثم التحقق من القراءة بعد الدفع.
2. تحقق JSON Schema كامل وخط اعتماد inbox من الحجر إلى التفعيل.
3. قياس زمن/تكلفة مهام مرجعية وتقرير بوابة قبل ادعاء إغلاق S0-013.
