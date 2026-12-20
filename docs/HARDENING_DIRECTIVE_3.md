# التوجيه الثالث — حالة التنفيذ T1..T10

> سجل تاريخي مؤرخ بجولته وإصداره المذكورين في رأسه: عبارات حالة النشر/الالتزام فيه تصف زمن تلك الجولة وتعليماتها، ولا تدّعي حالة حالية للمشروع (H-01).

المرجع: التوجيه الثالث للمدقّق العدائي (الجولة الثالثة: «من يتكلّم؟»)
على الإصدار 0.5.0. هذا الملف سجل تنفيذ محلي صادق: ما أُنجز، وما
بقي أحمر، والانحرافات المعلنة. اكتملت مراحل T1–T10 محليًا في
الشريحة الأخيرة (T7/T9/T10)؛ الأرقام الفعلية والأوامر في قسم
الشريحة الأخيرة أسفل الملف، والحدود الصريحة تبقى كما هي.

## انحرافات معلنة من قواعد التوجيه

- **لا commit ولا push في هذه الشريحة**: الدفع إلى GitHub قرار
  مالك لاحق (كما في الجولتين السابقتين)، والشجرة المحلية بلا
  commits. لذلك لا commit مستقل لملف القبول الأحمر ولا commit
  لكل مرحلة T في هذه الشريحة؛ الترتيب والاحمرار موثقان هنا
  بدلًا من ذلك، وتبقى القاعدة مخروقة بتصريح لا بصمت حتى يأمر
  المالك بالدفع.
- **لا LICENSE**: الترخيص قرار مالك ولم يُخترع.
- سكربتات المدقّق الأصلية (`b3s.py`/`b3t.py`/`b4.py`) لم تكن في
  المستودع؛ `tests/adversarial/scripts/round3/` إعادة بناء
  مكافئة من وصف S1–S6 في التوجيه، لا نسخ حرفية من ملفات
  المدقّق.

## ملف القبول والاحمرار قبل الإصلاح

`tests/adversarial/test_round3.py` (A1–A15) كُتب أولًا وشُغّل قبل
أي إصلاح، عبر عملية نواة حقيقية على `universal-service` (و`bare`
حيث ذُكر)، وبإعداد صادق: مفاتيح يولّدها الاختبار، `uao init`
للمالك، تسجيل موقّع للمعتمِد، و`uao bootstrap sign` بمفتاحي
الإنسانين.

الأمر: `PYTHONPATH=src python3 -m unittest tests.adversarial.test_round3 -v`

النتيجة قبل الإصلاح: **Ran 15 tests — FAILED (failures=13, errors=2)**؛
أي 15/15 حمراء، منها:

- A1/A2/A3/A5/A6/A12: الهجمات نجحت فعلًا (فاعل مخترع، سياق
  مضمّن، منحة جذرية بلا توقيع مُصدِر، حدث تدقيق مزوّر،
  `requested_by` مخترع، مورد قراءة مخترع).
- A7: `universal-service` بدأ على دولة جديدة بـ
  `simulated: false` و`bootstrap_mode: simulated_local_init`
  معًا — التناقض S5 بعينه.
- A8: `export_key_bytes` موجودة في الواجهة العامة.
- A9: مدير واحد أوصل قدرة inbox إلى `ENABLED` بصمت.
- A11: بُني `universal-service` داخل عملية المستدعي.
- A13/A14: بدأت النواة بمفتاحها في مجلد الحالة، وأُنشئ ملف
  مفتاح العميل تلقائيًا عند غيابه.
- A15: خطوات `b3s.py` الأربع كلها `SUCCEEDED`.
- A4/A10: رُفضا لكن لسبب/رسالة غير المطلوبين (لا فحص دور
  runtime، ولا `unknown field`) فعُدّا أحمرين.

## جدول المراحل

| المرحلة | الحالة | الدليل / ما بقي |
|---|---|---|
| T1 مبادئ نواة بأدوار رسائل | منجزة في الشريحة الثانية | A4/A14 خضراوان؛ `RPC_ROLES` من سجل مبدأ MAC؛ أغلفة مستقلة؛ طفرة `rpc-role-off` مقتولة بـA4 |
| T2 ربط الفاعل بالموقّع | منجزة في الشريحة الثانية | A1/A6 خضراوان؛ `actor_bindings` بـMAC؛ `requested_by` محسوب؛ طفرتا `actor-binding-off` و`requested-by-from-payload` مقتولتان بـA1/A6 |
| T3 السياق ملك النواة | منجزة في الشريحة الثالثة | A2 أخضر؛ `context_register` لمالك بظرف على بصمة السياق وحفظ MAC؛ execute بـ`context_id` فقط ومطابقة `grant.context_pack_id`؛ طفرة `inline-context-accepted` مقتولة بـA2 |
| T4 منحة جذرية بتوقيع المُصدِر | منجزة في الشريحة الثانية | A3 أخضر؛ ظرف مالك بشري على بصمة كل الحقول؛ لا `system`؛ wildcard صريح داخل البصمة وحدث تدقيق؛ طفرتا `issuer-signature-off` و`issuer-kind-system-allowed` مقتولتان بـA3 |
| T5 التدقيق لا يُكتب من الخارج | منجزة في الشريحة الثانية | A5 أخضر؛ حُذفت رسالة الإلحاق الخارجية؛ `audit_note` بـ`external.` فقط والفاعل هو الموقّع؛ status يعرض `kernel_events`/`external_events`؛ طفرة `audit-external-prefix-off` مقتولة بـA5 |
| T6 لا تهيئة محاكاة في الإنتاج ولا تصدير مفاتيح بشر | منجزة في هذه الشريحة | A7/A8 خضراوان؛ طفرتا `simulated-init-in-prod` و`export-human-key` مقتولتان بالاختبارين المسمّيين؛ هجرة `simulated_legacy` و`principal revoke` و`bootstrap sign --key-file` مختبرة |
| T7 حراسة المفاتيح وحدود نظام التشغيل | منجزة في الشريحة الأخيرة | A13 أخضر؛ مفتاح نواة خارج مجلد الحالة في غير المحاكى ورفض الافتراضي و`init` بلا مسار خارجي؛ `serve-kernel --run-as` ومقبس بمجموعة؛ `SO_PEERCRED` يقارن uid بالمبدأ المسجل على Linux وإعلان في status عند غيابه؛ اختيار HMAC (ب) `trust_model=kernel_fully_trusted_hmac`؛ طفرة `peercred-check-off` بقاتلها |
| T8 فصل الواجبات بالجذور | منجزة في الشريحة الثالثة | A9 أخضر؛ نصاب k=2 افتراضيًا أو `single_operator` معلن عند init مع `approval_independence` وتحذير عربي وrelease-check أصفر `sod_independence`؛ SoD بجذر التسجيل؛ طفرتا `quorum-off` و`sod-compare-controller` مقتولتان باختبارَيهما المسمّيين |
| T9 جدول رسائل لكل ملف وإغلاق داخل العملية | منجزة في الشريحة الأخيرة | A10/A11 خضراوان؛ `DISPATCH_TABLES` لكل ملف بحقول دقيقة وفرع approver القاموسي غائب في غير المحاكى وحقول زائدة `unknown field`؛ `build_hosted_system` يرفض غير المحاكى خارج عملية النواة و`in_process (dev)` موسوم؛ طفرتا `dispatch-table-shared` و`inprocess-prod-allowed` بقاتليهما |
| T10 ربط موارد القراءة والحقيقة المعلنة | منجزة في الشريحة الأخيرة | A12/A15 خضراوان؛ `resource_template` لكل عملية بما فيها القراءة أو `none` صريح ورفض `resource` مرسل حينها؛ `validate-manifest` يرفض غيابه و`none` للكتابة؛ STATUS مولّد بـ`trust_model` و`approval_independence` و`scripts/check-status-truth.py` |

## حدود لا تُخفى

الاكتمال محلي على مضيف واحد ضمن النطاق المختبر فقط. HMAC
متماثل: النواة تحفظ سرّ كل إنسان ملفوفًا بمفتاحها، ومن يملك
النواة ومفتاحها يستطيع التوقيع باسم أي إنسان — هذا حدّ معلن
يعالجه T7 أو يعلنه، ولا يُخفى هنا.

## نتيجة الشريحة الأولى (T6)

- `simulated_local_init` مسموح فقط حين `kernel.simulated is True`
  (demo/reference الموسومان). على `universal-service` و`bare`
  بلا مالك مسجّل تفشل البداية بـ`NoOwnerEnrolled` مع تعليمات
  `uao init`، ولا يُسجَّل `bootstrap-owner`/`bootstrap-approver`.
- حُذفت `export_key_bytes` و`export_key_for_vault` من الواجهة
  العامة؛ التحقق والحفظ الملفوف يحدثان دون إخراج بايتات مفتاح
  إنسان. `uao bootstrap sign --signer ... --role owner|approver
  --key-file ...` يوقّع بمفتاح الإنسان نفسه، والنواة تتحقق فقط.
- invariant: تركيبة `simulated=false` مع
  `bootstrap_mode=simulated_local_init` غير قابلة للتمثيل في
  `HostedSystem`، و`status` يعرض `trust` و`owner_enrolled`.
- هجرة: الزوج المحاكى على ملف غير محاكى يُعلَّم
  `trust: simulated_legacy` (يظهر في `status` وملخص الحالة)،
  وتُرفض كل توقيعاته على الملفات غير المحاكاة
  (موافقة/تسجيل/inbox/مصالحة/bootstrap)
  حتى يسجّل مالك حقيقي نفسه بـ`uao init` ومعتمِدًا حقيقيًا
  ويوقّعا bootstrap، ثم يُبطَل الزوج بـ`uao principal revoke`
  الموقّع بظرف مدير، فتعود `trust: enrolled`.
- أرقام فعلية بعد T6: ملف الجولة الثالثة 17 اختبارًا
  (A1–A15 + اختبارا T6): 4 خضراء (A7، A8، واختبارا T6)
  و13 حمراء هي A1–A6 وA9–A15 بانتظار T1–T5 وT7–T10.
  سكربت `b4.py` وحده صار `REFUSED` بـ`NoOwnerEnrolled`.
  الطفرتان الجديدتان: `mutations: 2, survived: 0` بأمر
  `python3 scripts/mutation-gate.py --only simulated-init-in-prod
  --only export-human-key`، وكلٌّ قُتلت باختبارها المسمّى.
  الحزمة الكاملة بعد T6: `Ran 467 tests — FAILED (failures=13)`
  بأمر `PYTHONPATH=src python3 -m unittest discover -s tests`،
  والفشل الثلاثة عشر كلها حالات الجولة الثالثة المتبقية أعلاه
  لا غير (454 خضراء). لم يُشغَّل `release-check` في هذه الشريحة
  لأن الجولة لم تكتمل وملف القبول أحمر عمدًا خارج T6.


## نتيجة الشريحة الثانية (T1/T2/T4/T5)

- **T1**: جدول `RPC_ROLES` في `kernel_host.py` بأدوار
  `runtime/owner/admin/approver/observer` تُقرأ من سجل المبدأ
  الموقّع بـMAC، لا من الرسالة. `grant_issue_root` للمالك فقط
  حتى مع ظرف صحيح؛ `execute` ورفاقه لـ`runtime` فقط؛
  `enroll`/`principal_revoke` لـ`admin`؛ و`approve`/`reconcile`/
  `inbox_stage` نقلٌ سلطته للظرف الداخلي. مبادئ أغلفة مستقلة:
  `runtime:service`، `runtime:worker-<id>`،
  `runtime:cluster-<node>`، `cli:<user>` (افتراضيًا `cli:local`)،
  ولكلٍّ ملف مفتاحه 0600. لا تسجيل ولا إنشاء مفتاح تلقائي في
  غير المحاكى؛ الغائب يفشل بتعليمات تسجيل صريحة (A14)، والدولة
  الجديدة بلا مالك تبقى `NoOwnerEnrolled` قبل فحص مفتاح الغلاف
  (A7). المبدأ القديم `uao.kernel-client` وملفه لا يُرحَّلان
  تلقائيًا: يجب تسجيل الأغلفة الجديدة وربط الفاعلين، ويمكن
  إبطال القديم بظرف مدير.
- **T2**: جدول `actor_bindings` بـMAC (إضافي على schema v4؛
  القواعد القديمة تحصل على جدول فارغ فيفشل الفاعل مغلقًا حتى
  يربطه مالك). الحمولة تحمل `actor_id` فقط مرجعًا، والهوية
  تُحمَّل من الربط بمبدأ الموقّع؛ قاموس `actor` القديم مرجع
  يطابق نوعه الربط ولا يمنح هوية. `requested_by` و`submitted_by`
  محسوبان في النواة والمخالف يُرفض (A1/A6). الربط بظرف مالك
  بشري أو الفاعل البشري نفسه: `uao actor bind`. في المحاكاة
  فقط ربط موسوم مدقّق (`actor_binding.simulated_created`).
- **T4**: `grant_issue_root` بظرف مُصدِر بشري مالك على بصمة كل
  الحقول (`root_grant_fields_digest`، ومنها `allow_wildcard`)؛
  بلا ظرف في غير المحاكى رفض، و`system` ليس مُصدِرًا جذريًا
  أبدًا حتى لو حمل دور owner وظرفًا صحيحًا، وwildcard بلا
  موافقة صريحة داخل البصمة مرفوض ومعها يصدر وحدث
  `grant.wildcard_issued` (A3). المنسّق لا يصدر باسم مالك من
  الحمولة: إما مُصدِر مالك صريح (عميل مالك + ملف مفتاحه) أو
  محاكى موسوم أو فشل مغلق. حيازة الخدمة/العامل ملف مفتاح
  المالك (`--owner/--owner-key-file` أو `UAO_OWNER_PRINCIPAL`/
  `UAO_OWNER_KEY_FILE`) تفويض مشغّل صريح؛ بلا إعداد مالك لا
  منحة جذرية جديدة. أمر `uao grant issue-root` يوقّع ويتصل
  كالمالك نفسه.
- **T5**: حُذفت رسالة إلحاق التدقيق الخارجية من dispatch ومن
  قائمة رسائل الخادم (بحث `src/` عن اسمها فارغ)؛ `audit_note`
  يقبل `external.*` فقط والفاعل هو الموقّع حتمًا وحقل `actor`
  في الحمولة مرفوض؛ `status` يعرض `kernel_events` و
  `external_events` منفصلين ومجموعهما `audit_events` (A5).
- حدود معلنة لم تُغلق في هذه الشريحة: سياق execute ما زال
  مضمّنًا حتى T3 (A2 أحمر، ويُرفض الآن لعدم ربط الفاعل قبل
  فحص السياق — لا يُدّعى إغلاق T3)؛ موارد القراءة غير مربوطة
  بالكامل حتى T10 (A12 أحمر بالسبب نفسه)؛ فصل الواجبات
  بالجذور حتى T8 (A9/A15 حمراوان: مدير واحد ما زال يوصل
  inbox إلى `ENABLED` بصمت)؛ جدول رسائل لكل ملف وإغلاق
  in-process حتى T9 (A10/A11 حمراوان)؛ حراسة مفاتيح نظام
  التشغيل وSO_PEERCRED ونموذج HMAC حتى T7 (A13 أحمر).
  سير عمل workflow الفرعي على `universal-service` يفشل مغلقًا
  ما لم يسجّل مالك `runtime:kernel-workflow` ويربط الفاعل
  ويصدر منحة للخطة الفرعية. المحاكاة ما زالت تحتوي اختصارات
  موسومة: تسجيل غلاف، ربط فاعل، مُصدِر منحة، موافقة محاكاة —
  ليست ثقة إنتاجية.
- الطفرات الست الجديدة قُتلت كلها باختباراتها المسمّاة:
  `mutations: 6, survived: 0` (مع clean check) بأمر
  `python3 scripts/mutation-gate.py --only actor-binding-off
  --only issuer-signature-off --only issuer-kind-system-allowed
  --only rpc-role-off --only audit-external-prefix-off
  --only requested-by-from-payload`. مجموع الطفرات صار 33؛
  لم تُشغَّل البوابة كاملة في هذه الشريحة.
- قفل النواة: ABI رُفع إلى 5 وبصمات `kernel.lock` حُدّثت
  وأُضيف `kernel/actor_bindings.py` إليه؛ التبرير في
  `docs/KERNEL_CHANGES.md` (تضييق فقط، لا توسيع سلطة).
- أرقام فعلية بعد الشريحة الثانية: ملف الجولة الثالثة 17 اختبارًا:
  10 خضراء (A1، A3، A4، A5، A6، A7، A8، A14، واختبارا T6)
  و7 حمراء هي A2 وA9 وA10 وA11 وA12 وA13 وA15 بانتظار
  T3/T7/T8/T9/T10. الحزمة الكاملة:
  `Ran 467 tests — FAILED (failures=7)` بأمر
  `PYTHONPATH=src python3 -m unittest discover -s tests`،
  والفشل السبعة كلها حالات الجولة الثالثة المتبقية أعلاه لا
  غير (460 خضراء). لم يُشغَّل `release-check` لأن الجولة لم
  تكتمل وملف القبول أحمر عمدًا خارج T1/T2/T4/T5/T6.


## نتيجة الشريحة الثالثة (T3/T8)

- **T3**: سجل سياقات في النواة (`kernel/contexts.py`، جدول
  `context_packs` إضافي على schema v4 بصفوف MAC؛ القواعد القديمة
  تحصل على جدول فارغ فيفشل التنفيذ مغلقًا حتى يسجّل مالك).
  رسالة `context_register` لدور `owner` فقط (RPC_ROLES) وتتطلب
  ظرف مالك بشري على بصمة السياق
  (`context_pack_fields_digest` على كل الحقول)؛ الحزمة المسجلة
  ثابتة وإعادة تسجيلها بشروط أوسع تُرفض. `execute` و
  `action_digest` يقبلان `context_id` فقط: أي `context` مضمّن
  يُرفض (A2)، والمجهول يُرفض قبل تسجيل أي محاولة، ويجب أن
  يطابق `grant.context_pack_id` قيمة `context_id` وإلا رفض.
  المنسّق يسجّل سياق مهمته عبر مسجّل مالك
  (`owner_context_registrar`، نفس تفويض مُصدِر المنحة المعلن)
  أو محاكى موسوم، وبلا مسجّل يفشل مغلقًا؛ demo يسجّل سياقيه
  محاكاةً موسومة. أمر `uao context register` يوقّع ويتصل
  كالمالك نفسه.
- **T8**: كل مبدأ يحمل `enrollment_root` (المديرون الذين
  سجّلوه؛ المؤسس جذره نفسه) ووضع النشر صف `kernel_config`
  موقّع بـMAC يُضبط عند init؛ غياب الصف يعني quorum أبدًا لا
  تخفيض صامت. تسجيل الأدوار الحساسة
  (approver/inspector/tester/operator/admin/owner) يتطلب نصاب
  k=2 افتراضيًا من مديرين مستقلين (مؤسسين أو مسجّلين بنصاب؛
  من سجّله مدير وحده لا يُحسب)، كلٌّ بظرفه على التسجيل نفسه
  شاملًا الأدوار (`uao principal enroll --also-by/--also-by-key`؛
  تأسيس مدير ثانٍ عند `uao init --founding-admin ...`). البديل
  `single_operator` معلن فقط عند `uao init --single-operator`:
  كل اعتماد يحمل `approval_independence: "single_operator"`،
  و`status` و`inbox status` يعرضان التحذير العربي «هذا التثبيت
  يديره شخص واحد؛ فصل الواجبات غير محقق»، و`release-check`/
  `gate-report` يُظهران بند `sod_independence` أصفر (warn) مع
  السبب لا نجاحًا صامتًا. فحص فصل الواجبات (اعتمادات وinbox و
  `distinct_humans`) يقارن جذر التسجيل لا `controller`: شخصان
  سجّلهما مدير وحده ليسا مستقلين مهما اختلفت أسماء المتحكمين،
  وشخصان سجّلهما نصاب مستقلان ولو تشاركا اسم متحكم. مرحلة
  inbox تتطلب أيضًا دور المرحلة المسجّل للموقّع. حدود معلنة:
  حالة quorum بمدير مؤسس واحد لا تستطيع تسجيل أدوار حساسة
  (فشل مغلق مع تنبيه `quorum_ready` عند init) ولا توجد ترقية
  صامتة إلى single_operator؛ إعدادات الاختبارات الصادقة ذات
  المشغّل الواحد صارت تعلن `single_operator` صراحة.
- إصلاح مرافق: قراءة ملفات المفاتيح الخام لا تجرّد CR/LF من
  مفتاح 32 بايت ينتهي بهما (`vault.key_file_bytes`)؛ كان ذلك
  يسبب فشلًا متقطعًا في إعداد الاختبارات.
- الطفرات الثلاث الجديدة قُتلت كلها باختباراتها المسمّاة:
  `mutations: 3, survived: 0` بأمر
  `python3 scripts/mutation-gate.py --only inline-context-accepted
  --only quorum-off --only sod-compare-controller`؛ قاتل
  `inline-context-accepted` هو A2، وقاتل `quorum-off` اختبار
  النصاب المباشر `test_t8_quorum_enrollment_and_single_operator_labelling`
  (لأن فحص الجذر في inbox يحجب A9 وحده حتى مع k=1)، وقاتل
  `sod-compare-controller` هو
  `test_t8_sod_by_enrollment_root_not_controller`. مجموع
  الطفرات صار 36؛ لم تُشغَّل البوابة كاملة في هذه الشريحة.
  أُصلح أصل طفرة `bootstrap-signature-off` المتقادم من شريحة
  T6 وطفرة `sod-same-controller` لتشير إلى فحص الجذر، ورُفع
  خط أساس رفعات الأمن إلى العدّ الفعلي.
- قفل النواة: ABI رُفع إلى 6 وبصمات `kernel.lock` حُدّثت
  وأُضيف `kernel/contexts.py` إليه؛ التبرير في
  `docs/KERNEL_CHANGES.md` (تضييق فقط، لا توسيع سلطة).
- أرقام فعلية بعد الشريحة الثالثة: ملف الجولة الثالثة 20
  اختبارًا: 16 خضراء (A1–A9، A14، A15، اختبارا T6، واختبارات
  T3/T8 الثلاثة) و4 حمراء هي A10 وA11 وA12 وA13 بانتظار
  T7/T9/T10. A15 اخضرّت بفعل T3/T8 (كل خطوات
  `b3s.py`/`b3t.py`/`b4.py`/`inbox_single_operator.py` صارت
  REFUSED) لكن ذلك لا يعني إنجاز T10: ربط موارد القراءة
  (A12) لم يُنفذ، وخطوات b3t تُرفض لعدم ربط الفاعل/السياق
  المضمّن لا لربط المورد. الحزمة الكاملة:
  `Ran 470 tests — FAILED (failures=4)` بأمر
  `PYTHONPATH=src python3 -m unittest discover -s tests`،
  والفشل الأربعة كلها حالات الجولة الثالثة المتبقية أعلاه لا
  غير (466 خضراء). لم يُشغَّل `release-check` كاملًا لأن
  الجولة لم تكتمل وملف القبول أحمر عمدًا خارج T3/T8؛ بند
  `sod_independence` الأصفر مختبر عبر `gate_report` في اختبار
  T8.

## نتيجة الشريحة الأخيرة (T7/T9/T10) — اكتمال محلي

- **T7**: على الملفات غير المحاكاة (`bare`/`universal-service`)
  يرفض بدء النواة مفتاحَ نواة داخل مجلد الحالة، والافتراضي
  `<state>.kernel.key` مرفوض صراحة (A13)؛ فحص المالك أولًا حتى
  تبقى الدولة الجديدة `NoOwnerEnrolled` (A7). `uao init` يرفض
  بلا `--kernel-key-file`/`UAO_KERNEL_KEY_FILE` خارج مجلد
  الحالة. `uao serve-kernel --run-as <user>` يفرض euid العملية
  داخل النواة، و`--socket-group` يجعل المقبس 0660 بمجموعة
  وإلا 0600؛ `docs/DEPLOYMENT_KERNEL.md` يوثق التخطيط والهجرة
  بنقل المفتاح نفسه وsystemd `User=`. سجل المبدأ يحمل
  `os_uid` مربوطًا بظرف التسجيل وصف MAC؛ على Linux يقارن
  الخادم `SO_PEERCRED` uid الطرف بالمسجل بعد تحقق الظرف،
  وuid مسجل مع peercred غير متاح يفشل مغلقًا، وبلا uid مسجل
  يتكلم HMAC وحده ويعلن `status` حالة peercred
  (`so_peercred`/`unavailable`/`not_applicable_in_process_dev`)
  وموقع المفتاح و`signer_os_uid_registered`. اختيار HMAC
  الموثق هو الخيار (ب) بصدق: `trust_model:
  "kernel_fully_trusted_hmac"` في status وملخص الحالة و
  `SECURITY.md` وSTATUS المولّد، مع جملة الحد الصريحة أن
  النواة تحفظ سرّ كل إنسان ومن يملكها يوقّع باسم أي إنسان؛
  لم يُفعَّل متحقق Ed25519 ولم يُدَّعَ.
- **T9**: `DISPATCH_TABLES[profile]` في `kernel_host.py` بحقول
  دقيقة لكل رسالة (`additionalProperties: false`)؛ فحص الدور
  أولًا (من يتكلّم، A4) ثم جدول الحقول. حقول المحاكاة فقط
  (`approve.approver` و`grant_issue_root.simulated_issuer`)
  غائبة من جداول غير المحاكى فتُرفض `unknown field` (A10)،
  وأي حقل زائد لأي رسالة يُرفض كذلك؛ `requested_by` لم يعد
  حقلًا أصلًا (A6)، وحقل inbox صار `actor_identity` ادعاءً
  يطابق موقّع ظرف البوابة. علامة عملية نواة يضبطها
  `kernel/server.py:main()` وحده؛ `build_hosted_system` يرفض
  غير المحاكى دونها (A11)، والمحاكى داخل العملية موسوم
  `in_process (dev)` في status والخدمة والعروض. حدّ صريح:
  البناء المباشر `build_universal_system(mode="service")`
  داخل العملية ما زال مسار تطوير موسومًا لا مرفوضًا؛ نطاق
  A11 هو `build_hosted_system` كما في التوجيه.
- **T10**: كل عملية تعلن `resource_template` بما فيها
  القراءة أو `none` صريح (للقراءة فقط)؛ الفراغ مرفوض عند
  الإنشاء، و`none` للكتابة مرفوض، وإرسال `resource` مع
  `none` مرفوض في dispatch والبوابة وبصمة الفعل (A12)،
  والموارد الفعّالة في منح الجذر هي المشتقة/`none` لا
  وسم المهمة. الصفوف القديمة: قراءة بلا قالب تُحمَّل
  `none` صريحًا (تضييق) وكتابة بلا قالب تُرفض.
  `validate-manifest` يرفض غياب القالب و`none` مع كتابة.
  `release.json` يحمل `trust_model` و`approval_independence`
  (لكل تثبيت: quorum افتراضيًا أو single_operator معلن؛
  حالة قبول release-check محاكاة)، و`scripts/gen-status.py`
  يولّدهما في STATUS ويفشل بلا كتابة عند غيابهما، و
  `scripts/check-status-truth.py` يقارن الكتلة المولّدة
  بـrelease.json ويفشل عند أي اختلاف (مختبَر بنسخة معدّلة).
- الطفرات: أُضيفت `peercred-check-off` و`dispatch-table-shared`
  و`inprocess-prod-allowed` بقاتليها المسمّين، ثم
  `resource-none-allowed` و`kernel-key-location-off` و
  `os-uid-binding-off` لحارسة رفعات الأمن الجديدة ورفع خط
  أساس Q7 في التغيير نفسه؛ أُصلحت A3 لتفصل رفض غياب ظرف
  المُصدِر عن رفض حقل `issuer` حتى لا يحجب أحدهما الآخر.
  المجموع **42 طفرة**.
- قفل النواة: ABI رُفع إلى 7 (`KERNEL_ABI` يطابقه؛ كان
  متقادمًا عند 5 مقابل قفل 6) وبصمات `kernel.lock` حُدّثت؛
  التبرير في `docs/KERNEL_CHANGES.md` (تضييق فقط).
  الإصدار رُفع إلى **0.6.0** باتساق (`__init__` مصدر وحيد،
  README وCHANGELOG وclaims).
- أرقام فعلية بأوامرها:
  - `PYTHONPATH=src python3 -m unittest discover -s tests`
    داخل release-check: **476 اختبارًا ناجحًا** (ملف الجولة
    الثالثة 26 اختبارًا: A1–A15 واختبارات T3/T6/T7/T8/T9/T10
    كلها خضراء).
  - `python3 scripts/mutation-gate.py` داخل بوابات تصليب
    release-check: **mutations: 42, survived: 0**.
  - `./scripts/release-check.sh --out release.json`:
    **pass (ok=true)**، إصدار 0.6.0، تقييم 14/14، فوضى 9/9،
    عنقود 24/24، `trust_model=kernel_fully_trusted_hmac`،
    `approval_independence=quorum`، و`sod_independence: pass`
    لحالة القبول؛ تثبيت single_operator يبقى أصفر بتصميمه.
  - `python3 scripts/gen-status.py --write` ثم
    `python3 scripts/check-status-truth.py`: مطابق؛ ونسخة
    STATUS معدّلة يدويًا تفشل بـexit 1.
  - فحص القسم 9 حرفيًا:
    `rg -n 'payload\["actor"\]|payload\.get\("issuer"|payload\.get\("requested_by"|export_key_bytes|"audit_append"' src/uao`
    **فارغ** (exit 1 من rg).
  - `uao status --state <fresh> --profile universal-service`
    بلا مالك: exit 1 و`NoOwnerEnrolled`. ومع مالك مسجل
    وتخطيط T7 و`runtime:service` بـ`--os-uid`:
    `trust_model=kernel_fully_trusted_hmac`،
    `approval_independence=single_operator` (معلن عند init)،
    `kernel_mode=process`، `bootstrap_mode=signed`،
    `peercred=so_peercred`،
    `kernel_key_location=outside_state_directory`.
  - `uao serve-kernel --run-as nobody` من euid مختلف: رفض
    صريح exit 1 قبل البدء.
- ما بقي / حدود لا تُخفى: لا commit ولا push ولا GitHub
  (قرار مالك، الشجرة المحلية متسخة بلا commits جديدة)؛ لا
  LICENSE (قرار مالك)؛ لا مفاتيح عامة ولا KMS/HSM/IdP ولا
  إنتاج موزع ولا شبكة/أجهزة حقيقية ولا عزل حاويات منفذ؛
  root يملك المضيف والنواة موثوقة بالكامل تحت HMAC؛
  الاكتمال محلي على مضيف واحد ضمن النطاق المختبر فقط،
  ولا ادعاء 100% ولا إغلاق S0-013. لا بند STOP متعذر في
  T7/T9/T10؛ release-check أخضر ضمن هذا النطاق المعلن.
