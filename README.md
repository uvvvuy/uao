# UAO — المنسّق الشامل التكيفي

**Universal Adaptive Orchestrator**

هذه أول شريحة تنفيذية حقيقية من UAO: **Walking Skeleton** صغير يعمل من الطرف إلى الطرف، مبني على حزمة المعمارية v0.4.0. ليس منصة كاملة، ولا يدّعي إدارة ألف وكيل وألف أداة بعد.

## الفكرة ببساطة

UAO **نواة تنسيق واحدة ثابتة**. لا نعيد بناء النواة لكل مهمة؛ نبدّل حولها **حزمة السياق والغلاف الوظيفي**: الهدف، والأدوات المسموحة، والموارد، ومستوى المخاطرة، وطريقة التحقق.

```text
الهدف
  -> حزمة سياق + غلاف وظيفي
  -> نواة ثابتة (سجل، سياسة، تفويض، موافقات، تدقيق)
  -> بوابة أدوات إلزامية
  -> وكيل / أداة / نموذج / خوارزمية / إنسان
```

القاعدة الأمنية الحاكمة: **لا أثر خارج البوابة**. الوكيل لا يمسك الأداة مباشرة؛ يطلب، فتتحقق البوابة من الهوية والتفويض والسياسة والموافقة ومنع التكرار، ثم تنفذ وتسجل.

## ما بُني في هذه الشريحة

- سجل قدرات يفرّق بين `Provider / Component / Deployment / Endpoint / Operation / CapabilityClaim`.
- دورة حياة صارمة: `DISCOVERED -> QUARANTINED -> INSPECTED -> TESTED -> APPROVED -> ENABLED` دون قفزات.
- عدّ صحيح: الوكلاء والأدوات تُعدّ عند مستوى المكوّن وإصداره فقط؛ النسخ المنشورة ونقاط الاتصال والعمليات والمحولات والمفاتيح لا تضخّم العدد.
- حزم سياق وأغلفة وظيفية تبدّل الأدوات والسياسة المسموحة دون تغيير النواة.
- تفويض متسلسل مضيّق: التفويض الفرعي لا يوسّع العمليات أو الموارد أو الصلاحيات أو العمر أو الميزانية أو العمق.
- سياسة **Fail Closed**: المجهول أو المنتهي أو غير المفعّل أو خارج النطاق يُرفض.
- موافقة بشرية مرتبطة ببصمة الطلب الدقيقة، تُستهلك مرة واحدة، وتمنع الموافقة الذاتية وموافقة الوكيل.
- بوابة أدوات تسجل قصد التنفيذ قبل الأثر، وتمنع التكرار بمفتاح idempotency، وتحتفظ بسجل تدقيق بسلسلة بصمات Hash Chain مع حجب الأسرار.
- حالة دائمة اختيارية في SQLite بالمكتبة القياسية: القدرات ودورة حياتها، التفويضات، الموافقات، قصد التنفيذ والمحاولات والنتائج، منع التكرار، التدقيق، والنتيجة المجهولة والمصالحة. حجز القصد واستهلاك الموافقة وميزانية التفويض وحدث التدقيق معاملة ذرية واحدة قبل الأثر.
- استئناف آمن بعد الإغلاق أو قتل العملية: الأثر المكتمل يُعاد من النتيجة المسجلة دون تنفيذ جديد، والمحاولة المنقطعة تصبح `unknown_outcome` وتُحظر إعادة إرسالها حتى مصالحة بدليل.
- نتيجة مجهولة `unknown_outcome` تفتح حالة مصالحة وتمنع إعادة التنفيذ الأعمى حتى يقدَّم دليل.
- وكيل تجريبي وأداة قراءة وأداة كتابة قابلة للتراجع، كلها عبر البوابة فقط.
- مجلد إسقاط `capabilities/inbox/`: اكتشاف ملفات manifest بصيغة JSON/YAML وحجرها دون تنفيذ أي كود وارد ودون تفعيل تلقائي.
- مدقق JSON Schema محلي بالمكتبة القياسية فقط للعقود الثلاثة عشر في `docs/contracts/`، مع `$ref` المحلية والشروط `if/then/else` والأنماط والتنسيقات وأخطاء بمسار الحقل، ورفض fail-closed لأي كلمة مفتاحية غير مدعومة.
- تحقق دلالي فوق المخطط: لا اعتماد ذاتي معلن في البيان، لا تشغيل بلا عزل أو شبكة مفتوحة، لا صلاحيات wildcard/admin، لا أسرار خام أو تسليم أسرار عبر البيئة، لا نقاط SSRF خاصة، ولا أثر خطير بموافقة ضعيفة أو idempotency مجهولة.
- خط اعتماد inbox كامل ومتسلسل: اكتشاف ← حجر ← فحص ← اختبار عقد ثابت دون تنفيذ ← اعتماد من شخص مختلف عن المقدّم ← تفعيل كخطوة منفصلة، مع سجل تاريخ دائم في SQLite ومنع قفز المراحل.
- قياس مرجعي محلي أولي (`benchmark`): خمس مهام ثابتة — قراءة عبر البوابة، كتابة قابلة للتراجع بموافقة ثم تراجع فعلي، إعادة الطلب نفسه دون أثر مكرر، رفض سياسة/تفويض، وتحقق ثابت من العقود الثلاثة عشر وبيان inbox — على حالة SQLite مؤقتة افتراضيًا، مع زمن كل مهمة (متوسط وp50/p95/أقصى) ونجاحها ومحاولات البوابة وأحداث التدقيق وحجم قاعدة البيانات، وتقرير JSON قابل للقراءة آليًا وملخص عربي. «التكلفة» مؤشرات موارد محلية فقط؛ لا مال ولا تكلفة مزود.
- واجهة أوامر: `demo` و`demo --state` و`status --state` و`benchmark` و`validate-manifest` و`validate-contract` و`list-contracts` و`list-capabilities` و`scan-inbox` و`inbox scan/status/inspect/test/approve/enable/reject`، مع رسائل عربية تشرح الحالة والخطوة التالية.
- عقود v0.4 الثلاثة عشر منسوخة كما هي في `docs/contracts/`، وأمثلة صالحة لكل عقد وأمثلة غير صالحة في `examples/contracts/`.
- اختبارات آلية للمسارات الناجحة والعدائية.

## ما لم يُبنَ بعد

- المخزن الدائم محلي أحادي الكاتب؛ لا تزامن متعدد العمليات للكتابة، ولا تجزئة، ولا نسخ احتياطي أو تشفير لقاعدة البيانات بعد. وضع `demo` بلا `--state` ما يزال في الذاكرة.
- لا شبكة، ولا موصلات حقيقية (MCP/API/نماذج)، ولا عزل حاويات، ولا خزنة أسرار فعلية.
- لا واجهة مستخدم، ولا مجدول، ولا ذاكرة طويلة الأجل، ولا تخطيط ذكي بنموذج لغوي.
- لا إثبات لحجم 100 أو 500 أو 1000+؛ الأعداد الحالية في الـdemo هي وكيل واحد وأداتان مفعّلة، وأداة مثال محجورة.
- القياس المرجعي أولي ومحلي على وكيل تجريبي واحد وأداتين: ليس تقرير بوابة مستقلًا، ولا يغلق S0-013، ولا يثبت أي حجم 100/500/1000+.
- شريحة العقود وخط اعتماد inbox والقياس المرجعي مدفوعة إلى GitHub ضمن هذه الدفعة المجمعة.
- اختبار العقد في خط inbox ثابت: يفحص المخططات والحدود والروابط الداخلية دون تنفيذ القدرة أو تشغيل كودها في Sandbox؛ فحص الترخيص الفعلي وSBOM والثغرات والتوقيع خارجيًا ما يزال عملًا لاحقًا.

## التشغيل

يتطلب Python 3.11 أو أحدث، وبلا أي اعتماديات خارجية في هذه الشريحة.

```bash
cd ~/workspace/projects/uao
PYTHONPATH=src python3 -m uao demo
PYTHONPATH=src python3 -m uao demo --state /tmp/uao-state.db
PYTHONPATH=src python3 -m uao demo --state /tmp/uao-state.db
PYTHONPATH=src python3 -m uao status --state /tmp/uao-state.db
PYTHONPATH=src python3 -m uao list-capabilities
PYTHONPATH=src python3 -m uao list-contracts
PYTHONPATH=src python3 -m uao validate-manifest capabilities/inbox/example-text-normalizer.yaml
PYTHONPATH=src python3 -m uao scan-inbox
PYTHONPATH=src python3 -m uao benchmark
PYTHONPATH=src python3 -m uao benchmark --iterations 20 --json --report /tmp/uao-benchmark.json
```

## خط اعتماد قدرة من inbox

وضع الملف في المجلد لا يعني الثقة. الخطوات منفصلة ولا يمكن قفزها، والاعتماد يجب أن يكون من شخص مختلف عن مقدّم القدرة، والتفعيل خطوة لاحقة مستقلة:

```bash
cd ~/workspace/projects/uao
PYTHONPATH=src python3 -m uao inbox scan --state /tmp/uao-state.db --submitted-by submitter-1
PYTHONPATH=src python3 -m uao inbox status --state /tmp/uao-state.db
PYTHONPATH=src python3 -m uao inbox inspect --state /tmp/uao-state.db --id org.example.text-normalizer --actor inspector-1
PYTHONPATH=src python3 -m uao inbox test --state /tmp/uao-state.db --id org.example.text-normalizer --actor tester-1
PYTHONPATH=src python3 -m uao inbox approve --state /tmp/uao-state.db --id org.example.text-normalizer --actor approver-1
PYTHONPATH=src python3 -m uao inbox enable --state /tmp/uao-state.db --id org.example.text-normalizer --actor operator-1
PYTHONPATH=src python3 -m uao inbox status --state /tmp/uao-state.db --id org.example.text-normalizer
```

## الاختبارات

```bash
cd ~/workspace/projects/uao
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## ربط قدرة جديدة

ضع ملف manifest كاملًا بعقد v0.4 في `capabilities/inbox/` ثم شغّل `inbox scan` مع `--state` و`--submitted-by`. سيُكتشف ويُحجر فقط. بعدها يمر بالفحص واختبار العقد والاعتماد من شخص مختلف عن المقدّم ثم التفعيل المنفصل؛ وحتى بعد التفعيل لا يعمل إلا عبر بوابة الأدوات وبوجود handler/موصل موثوق مسجل بالكود.

## الوثائق

- `STATUS.md` — الحالة الدقيقة ونتائج الاختبارات والخطوة التالية.
- `docs/ARCHITECTURE.md` — معمارية هذه الشريحة وعلاقتها بـv0.4.
- `docs/SECURITY.md` — نموذج التهديد والضوابط المنفذة وحدودها.
- `docs/ROADMAP.md` — الطريق من Walking Skeleton إلى بوابات 100/500/1000+.
- `docs/contracts/` — عقود JSON Schema من حزمة v0.4.0 كما هي.
