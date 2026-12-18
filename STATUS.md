# حالة UAO

آخر تحديث: 2026-12-18

## الخلاصة

بُني أول Walking Skeleton تنفيذي محلي في `~/workspace/projects/uao`، جاهز للدفع إلى GitHub عند إنشاء المستودع ومنح الوصول. محاولة إنشاء المستودع عبر تكامل GitHub رُفضت بـ`403 Resource not accessible by integration`؛ لم يُضف أي remote ولم يحدث أي دفع.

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
- CLI: `demo` و`validate-manifest` و`list-capabilities` و`scan-inbox`.
- عقود v0.4 الثلاثة عشر منسوخة دون تغيير في `docs/contracts/` (تم التحقق بالمقارنة ملفًا ملفًا).
- README عربي و`docs/ARCHITECTURE.md` و`docs/SECURITY.md` و`docs/ROADMAP.md`.

## نتائج التحقق الفعلية

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
# Ran 22 tests in 0.014s — OK

PYTHONPATH=src python3 -m uao demo
# agents=1, tools=2, components ENABLED=3, operations=4
# audit_events=5, audit_chain_valid=true, read replay without duplicate effect=true

PYTHONPATH=src python3 -m uao list-capabilities
# demo ENABLED + example manifest QUARANTINED (tools=3 incl. quarantined example)

PYTHONPATH=src python3 -m uao validate-manifest capabilities/inbox/example-text-normalizer.yaml
# valid=true

PYTHONPATH=src python3 -m uao scan-inbox
# example discovered and QUARANTINED; nothing executed or enabled
```

بيئة التحقق: Python 3.12.3 محليًا؛ الكود يستهدف 3.11+.

## حدود الشريحة

- حالة في الذاكرة فقط؛ لا استمرارية ولا استئناف بعد قتل العملية بعد، فلا يُدّعى إغلاق معيار S0-013 الكامل (100 مهمة و20 استئنافًا وقياس تكلفة).
- لا شبكة ولا موصلات حقيقية ولا عزل ولا خزنة أسرار ولا واجهة مستخدم ولا نموذج لغوي.
- هويات محلية بلا مصادقة تشفيرية، وتدقيق في الذاكرة.
- فحص manifest هيكلي؛ لا ترخيص/SBOM/ثغرات/توقيع بعد.
- لا إثبات لأي حجم 100/500/1000+.

## حالة git

- مستودع git محلي مهيأ على فرع `main`، بلا remote.
- لم يُنشأ commit أول لأن هوية git (`user.name`/`user.email`) غير معدة في البيئة، ولم تُختلق هوية وهمية. الملفات جاهزة للإضافة والالتزام فور توفر الهوية أو إنشاء المستودع.

## الخطوة التالية

1. ينشئ Vooo مستودعًا خاصًا باسم `uao` في حسابه ويمنح تطبيق Muse الوصول إليه.
2. تدفع جود هذا المشروع، وتتحقق من القراءة والكتابة، وتنشئ أول commit بهوية صحيحة.
3. تبدأ الشريحة التالية: حالة دائمة واستئناف دون أثر مكرر، ثم تحقق JSON Schema كامل وخط اعتماد inbox.
