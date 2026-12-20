# التوجيه الرابع — حالة التنفيذ U1..U7

> سجل تاريخي مؤرخ بجولته وإصداره المذكورين في رأسه: عبارات حالة النشر/الالتزام فيه تصف زمن تلك الجولة وتعليماتها، ولا تدّعي حالة حالية للمشروع (H-01).

المرجع: التوجيه الرابع للمدقّق العدائي (الجولة الرابعة: «الحامل
ليس المتكلّم») على الإصدار 0.6.0، commit
`bd95f7ff26a0ba28da413df45e30f4a38a063fe2`. هذا الملف سجل
تنفيذ محلي صادق: ما أُنجز، وما بقي أحمر، والانحرافات المعلنة.

## قرار المالك وانحرافات معلنة من قواعد التوجيه

- **قرار مالك صريح**: التنفيذ محلي، والدفع دفعة واحدة بأمر
  المالك رغم الرفض الإجرائي في التوجيه (V0/U0). لذلك **لا فرع
  `round4`، ولا commits مراحل، ولا GitHub في هذه الشريحة**؛
  هذا انحراف موثق عن U0 بقرار مالك، لا بصمت، ويبقى الرفض
  الإجرائي قائمًا من جهة المدقّق حتى يقرر المالك غير ذلك.
  الترتيب والاحمرار موثقان هنا بدلًا من تاريخ git.
- **لا LICENSE**: الترخيص قرار مالك ولم يُخترع.
- سكربتات المدقّق الأصلية (`b5.py` وسيناريو النِصاب) لم تكن
  في المستودع؛ `tests/adversarial/scripts/round4/b5.py` و
  `quorum.py` إعادة بناء مكافئة من وصف V1–V6 والقسم 4 في
  التوجيه، لا نسخ حرفية من ملفات المدقّق، ومكتوب ذلك في رأس
  كل ملف.
- مكتبة قياسية فقط، ولا إصلاح في `src/` في شريحة القبول هذه.

## ملف القبول والاحمرار قبل الإصلاح

`tests/adversarial/test_round4.py` (D1–D13) كُتب أولًا وشُغّل
قبل أي إصلاح، عبر عملية نواة حقيقية على `universal-service`
وبالإعداد الصادق نفسه في `test_round3.py`: مفاتيح يولّدها
الاختبار، `uao init` للمالك، تسجيل موقّع للمعتمِد ولأغلفة
التشغيل مع `--os-uid`، و`uao bootstrap sign` بمفتاحي
الإنسانين. مفتاح النواة خارج مجلد الحالة
(`UAO_KERNEL_KEY_FILE`) ومفاتيح الأغلفة تحت
`UAO_WRAPPER_KEY_DIR` خارج مجلد الحالة أيضًا.

الأمر: `PYTHONPATH=src python3 -m unittest tests.adversarial.test_round4 -v`

النتيجة قبل الإصلاح: **Ran 13 tests — FAILED (failures=11,
errors=2)**؛ أي 13/13 حمراء:

- D1/D2/D3: ربط المالك إنسانًا آخر وإنسانًا غير مسجّل واسم
  المالك بنوع `agent` كلها نجحت (V1/V2).
- D4: `record_save` من `runtime` نجح وأعاد `saved: true` (V3).
- D5: رسالة `task_transition` غير موجودة أصلًا؛ وحقن سجل
  مهمة `succeeded` مزوّر في SQLite ثم الاستئناف أوصل النتيجة
  المزوّرة (`FORGED`) إلى مدخل المهمة اللاحقة ونجحت الخطة
  (تحقق منفصل من مسار الاستئناف نفسه).
- D6: `init --founding-admin` في أمر واحد أعطى
  `approval_independence: quorum` و`sod_warning_ar: null` (V4).
- D7: أمر `uao admin join` غير موجود (argparse يرفضه).
- D8: تسجيل `runtime:extra` بلا `os_uid` نجح بصمت (V5).
- D9: `principal_key_file` يتجاهل `UAO_WRAPPER_KEY_DIR` ويعيد
  مسارًا داخل مجلد الحالة (V5).
- D10/D12: رسالة `actor_session_open` غير موجودة
  (`unknown kernel message`) — خطأا الملف.
- D11: التنفيذ بلا جلسة فاعل نجح (V6).
- D13: خطوات `b5.py` ‏X2 وX2b وX3 وX5c كلها `SUCCEEDED`
  وبقي X1b وحده `REFUSED`.

## جدول القبول D1–D13

| الاختبار | الهجوم | المتوقع بعد U1–U7 |
|---|---|---|
| D1 | المالك يربط `approver-1` (إنسان مسجَّل) بظرف المالك | رفض حرفي: «human actor binding requires the human's own envelope»؛ وربط الإنسان نفسه بظرفه مع `expires_at` ينجح |
| D2 | المالك يربط `ghost-human` بنوع `human` بلا مبدأ مسجَّل | رفض يسمّي الإنسان والتسجيل (`human` + `registered`) |
| D3 | ربط `vooo` بنوع `agent`، وتسجيل مبدأ `vooo` بنوع `agent` | رفض حرفي في الحالتين: «identity id already exists with kind human» |
| D4 | `record_save`/`records_load` من `runtime` لثلاثة جداول | الرسالة غير موجودة في الملف غير المحاكى (`unknown kernel message`) |
| D5 | `task_transition` إلى `succeeded` بلا محاولة نواة، وسجل مهمة مزوّر يُحقن في SQLite ثم استئناف الخطة | الانتقال يُرفض مسمّيًا `attempt_id`/`result_digest`/MAC؛ والاستئناف يرفض الحالة المزوّرة أو يعيد المهمة أو يعلّمها `blocked_unknown`، ولا تصل النتيجة المزوّرة إلى أي مدخل لاحق |
| D6 | `init --founding-admin` في الأمر نفسه + سيناريو `quorum.py` | `approval_independence: quorum_declared` لا `quorum`، والتحذير العربي الحرفي، وبند `sod_independence` في gate-report أصفر (warn/yellow) |
| D7 | مؤسس ثانٍ ينضم بـ`uao admin join` من `os_uid` نفسه | يبقى `quorum_declared` مع التحذير وgate أصفر؛ والمسار الإيجابي `quorum_os_separated` بمستخدم نظام مختلف يُختبر يدويًا لا بتزييف uid (STOP في U4) |
| D8 | تسجيل `runtime:*`/`cli:*` بلا `os_uid`، ثم بـ`--no-peercred` معلَن | الأول يُرفض مسمّيًا `os_uid`/`--no-peercred`؛ والمعلَن يظهر في `status.wrappers_without_peercred` ويجعل gate أصفر |
| D9 | `UAO_WRAPPER_KEY_DIR` داخل مجلد الحالة | `principal_key_file` يحلّ تحت `UAO_WRAPPER_KEY_DIR`؛ والبدء بمفتاح غلاف داخل مجلد الحالة يفشل مسمّيًا مفتاح الغلاف ومجلد الحالة |
| D10 | تنفيذ باسم `agent-b` بجلسة `agent-a` وMAC صحيح على الطلب | رفض حرفي: «actor session does not match actor» قبل تسجيل أي محاولة؛ والجلسة نفسها باسم فاعلها تنجح |
| D11 | تنفيذ بلا جلسة، وبجلسة مزوّرة | رفض: «actor session required» للأول ورفض يسمّي جلسة الفاعل للثاني، بلا محاولات مسجلة |
| D12 | الغلاف يصنع جلسة بنفسه: بلا ظرف، وبظرف موقّع بمفتاح الغلاف | رفض يسمّي الظرف/الإثبات الناقص؛ وظرف المالك على بصمة الخطة يفتح جلسة الوكيل، وظرف الإنسان نفسه يفتح جلسته |
| D13 | إعادة `b5.py` حرفيًا | X1b وX2 وX2b وX3 وX5c كلها `REFUSED` ولا `SUCCEEDED` |

## عقد الواجهات المتوقعة (لمنفذي U1–U7)

الاختبارات صُممت لتنجح بعد تنفيذ U1–U7 دون تغييرها؛ الأشكال
التالية هي العقد الذي بُنيت عليه، ومكتوبة أيضًا في رأس
`test_round4.py`:

- **`actor_bind`** (رسالة قائمة): ربط `human`/`user` بغير
  ظرف الإنسان نفسه يرفض بالرسالة الحرفية في D1؛ الإنسان غير
  المسجّل يرفض مسمّيًا `human` و`registered`؛ تصادم النوع
  يرفض بالرسالة الحرفية في D3 في الربط والتسجيل معًا؛ ربط
  الإنسان لنفسه يحمل `expires_at` إلزاميًا ويظهر في سجل
  الربط مع `created_by` هو الإنسان.
- **`task_transition`** (رسالة جديدة، دور `runtime`): الحقول
  `plan_id` و`task_id` و`status` و`attempt_id` و
  `result_digest` و`actor_id` و`operation_key` و
  `idempotency_key` (و`human_task_id`/`approval_id` لحالتي
  الانتظار). `succeeded` بلا محاولة مطابقة في دفتر النواة
  يرفض مسمّيًا `attempt_id` أو `result_digest` أو MAC.
  سجلات `orchestration_plans`/`orchestration_tasks` محفوظة
  بـMAC النواة والتحميل يفشل مغلقًا عند عبث SQLite؛
  `client_orchestrator(...)` بتوقيعه الحالي (مع
  `owner_client` ومفتاح المالك) يبقى طريق الاستئناف،
  والمنسّق داخليًا يستعمل الانتقالات والجلسات دون أن يثق
  بمرآة `state.result`.
- **`approval_independence`**: إحدى `simulated` أو
  `single_operator` أو `quorum_declared` أو
  `quorum_os_separated` فقط، ولا `quorum` مجرّدة في أي
  مخرج. تقرير `init` و`status` وسجل الموافقة تحمل الدرجة
  و`sod_warning_ar`؛ تحذير `quorum_declared` الحرفي:
  «النِصاب مُعلَن من طقس واحد؛ الاستقلال غير مُثبت». بند
  `sod_independence` في `gate_report` أصفر (warn/yellow)
  عند `quorum_declared`.
- **`uao admin join --state S --id ID --controller C
  --key-file K --kernel-key-file KK [--kind human]`**: طقس
  المؤسس الثاني بنفسه عبر مقبس النواة، بلا `--by`؛ النواة
  تسجّل `os_uid` من `SO_PEERCRED`. التقرير يحمل `principal`
  و`os_uid` و`approval_independence` و`sod_warning_ar`.
  الانضمام من uid المؤسس الأول نفسه يبقى `quorum_declared`.
- **حراسة الأغلفة**: `principal enroll` لأي `runtime:*` أو
  `cli:*` بلا `--os-uid` يرفض إلا بـ`--no-peercred` معلَن
  مربوط بظرف التسجيل؛ المعلَنون يظهرون في
  `status.wrappers_without_peercred` ويجعلون gate أصفر
  ببند يسمّي الغلاف أو peercred. `principal_key_file(state,
  principal_id)` يحلّ تحت `UAO_WRAPPER_KEY_DIR` عند ضبطه،
  و`connect_or_launch_kernel` يرفض البدء إذا كان ملف مفتاح
  الغلاف داخل مجلد الحالة، برسالة تسمّي «wrapper key» ومجلد
  الحالة/الخارج، ودون ترك عملية نواة يتيمة.
- **`actor_session_open`** (رسالة جديدة، دور `runtime`):
  الحقول `actor_id` و`bound_runtime_principal` و`context_id`
  و`grant_id` و`plan_digest` و`envelope`، حيث
  `plan_digest = digest({"actor_id":…, "bound_runtime_principal":…,
  "context_id":…, "grant_id":…})` ببصمة `uao.canonical.digest`،
  والظرف (غرض `actor_session_open`) يوقّع الحقول الخمسة
  نفسها. للوكيل/الآلة الموقّع هو المالك البشري (إثبات
  الخطة)، وللإنسان الموقّع هو الإنسان نفسه. بلا ظرف أو بظرف
  الغلاف يرفض مسمّيًا الظرف/الإثبات. النجاح يعيد
  `session_id` و`session_key` (64 حرف hex، تُسلَّم مرة
  واحدة) و`actor_id` و`bound_runtime_principal` و
  `context_id` و`grant_id` و`expires_at`؛ الجلسة قابلة
  لإعادة الاستعمال ضمن عمرها وربطها.
- **`execute`/`approval_request`/`action_digest`** تحمل
  `session_id` و`session_mac` فوق توقيع الغلاف، حيث
  `session_mac` هو HMAC-SHA256 hex بمفتاح
  `bytes.fromhex(session_key)` على
  `digest(payload_without_session_mac)`. بلا جلسة الرفض
  الحرفي «actor session required»؛ وجلسة فاعل آخر الرفض
  الحرفي «actor session does not match actor» قبل تسجيل أي
  محاولة.

## جدول المراحل

| المرحلة | الحالة | الدليل / ما بقي |
|---|---|---|
| U0 الشكل الإجرائي | منحرف بقرار مالك صريح | تنفيذ محلي ودفع دفعة واحدة بأمر المالك؛ لا فرع ولا commits مراحل ولا GitHub في هذه الشريحة |
| U1 لا يُمثَّل إنسان إلا بإذنه | منفذة محليًا | D1/D2 خضراوان؛ التفاصيل والأرقام في قسم U1+U2 أدناه |
| U2 مساحة أسماء هوية واحدة | منفذة محليًا | D3 أخضر؛ التفاصيل والأرقام في قسم U1+U2 أدناه |
| U3 حالة المهام ملك النواة | منفذة محليًا | D4/D5 خضراوان؛ التفاصيل والأرقام في قسم U3 أدناه |
| U4 درجات الاستقلال بأسمائها | منفذة محليًا | D6/D7 خضراوان؛ الإيجابي `quorum_os_separated` يدوي بمستخدم نظام مختلف (STOP)؛ التفاصيل في قسم U5+U4 أدناه |
| U5 حراسة مفاتيح الأغلفة | منفذة محليًا | D8/D9 خضراوان؛ التفاصيل في قسم U5+U4 أدناه |
| U6 جلسة الفاعل | منفذة محليًا | D10/D11/D12 خضراء؛ التفاصيل والأرقام في قسم U6 أدناه |
| U7 الحقيقة المعلنة والطفرات | منجزة | إصدار 0.7.0؛ STATUS مولّد من release-check فعلي بدرجة الاستقلال وwrappers_without_peercred وtrust_model؛ طفرات 55 و0 ناجية؛ release-check ناجح 528 اختبارًا |


## U3 — حالة المهام ملك النواة (منفذة محليًا)

- **حذف باب السجلات**: `records_load`/`record_save` غائبتان من
  جداول إرسال الملفات غير المحاكاة (`bare`/`universal-service`)
  وبقيتا في جداول المحاكاة فقط (`demo`/`universal-reference`)
  موسومتين؛ الغياب من الجدول لا حارس شرطي (T9/A10). فحص
  القسم 9: `rg -n '"record_save"|"records_load"'
  src/uao/kernel_host.py` يظهر فقط في `_SIMULATED_RPC_ROLES`
  و`_SIMULATED_MESSAGE_FIELDS` وفرع المعالج الذي لا يصله ملف
  غير محاكى.
- **رسائل ملك النواة** (دور `runtime`): `orchestration_load`
  و`plan_save` و`task_transition` و`attempt_result`.
  `task_transition` بالحقول المتعاقد عليها (`plan_id`/`task_id`/
  `status`/`attempt_id`/`result_digest`/`actor_id`/
  `operation_key`/`idempotency_key` و`human_task_id`/
  `approval_id` للانتظار، وحقول مرآة عرض): `succeeded` و
  `compensated` يتطلبان محاولة في دفتر بوابة النواة حالتها
  `succeeded` وتطابق `(actor, operation_key, idempotency_key)`
  والفاعل مربوط بالموقّع و`result_digest` يساوي بصمة النتيجة
  المحفوظة في الدفتر؛ النواة تكتب مرآة النتيجة من المحاولة
  لا من حمولة الغلاف. `waiting_approval` يتطلب موافقة موجودة
  في النواة؛ `waiting_human` يتطلب مهمة بشرية في النواة أو
  محاولة assign/poll ناجحة في الدفتر نتيجتها تسمّي
  `human_task_id` نفسه (قناة شركة/إنسان خارجية: الدليل دفتر
  النواة لا ادعاء الحمولة). انتقالات الحالة مقيدة بخريطة
  شرعية، وتعريف الخطة غير قابل للتبديل، وخطة `succeeded`
  لا تُحفظ إلا وكل مهامها `succeeded`/`compensated` في سجلات
  النواة. `client_orchestrator(...)` بتوقيعه الحالي هو طريق
  الاستئناف (D5 يمر به)؛ عميل عملية نواة لا يفتح قاعدة
  الحالة مباشرة (يُرفض في `Orchestrator`)، والمخزن المباشر
  باقٍ لعملية النواة نفسها (workflow الفرعي) أو محاكاة
  صريحة تحمل مفتاح النواة.
- **MAC**: `orchestration_plans`/`orchestration_tasks` بـMAC
  النواة، والتحميل (`load_records`/`load_record` وفتح قابل
  للكتابة) يتحقق ويفشل مغلقًا عند عبث SQLite مسمّيًا MAC.
  أُضيف MAC أيضًا إلى `attempts` (دفتر الدليل الذي تثق به
  الانتقالات والاستئناف بعد إعادة التشغيل) و`human_tasks`
  (كائن الانتظار) للسبب نفسه. **حد معلن**: صفوف ما قبل U3
  غير الموقعة في هذه الجداول تفشل مغلقة عند الفتح/التحميل
  ولا تُوقَّع بصمت؛ لا مسار ترحيل موقّع في هذه الشريحة.
  `uao plan-status` صار يقبل `--kernel-key-file` (أو
  `UAO_KERNEL_KEY_FILE`) ويفشل مغلقًا بلا مفتاح.
- **الاستئناف**: `state.result` مرآة عرض فقط؛ حلّ القوالب
  ووسائط التعويض و`status` للمهمة `succeeded`/`compensated`
  يعيد قراءة النتيجة من دفتر النواة عبر `attempt_id`
  (`attempt_result`، مع فحص الربط والبصمة)، ومهمة ناجحة بلا
  `attempt_id` تفشل مغلقة بدل الثقة بالمرآة.
- **مهمة model**: لا باب جانبي وُجد، فلا STOP هنا؛ الدليل:
  المنسّق لا ينفّذ إلا عبر `_execute_once` الذي يرسل رسالة
  `execute` للنواة لكل الأنواع، ومواصفة `uao.model-local`
  (`kind=model`) مسجلة في كتالوج/بوابة النواة، وخطة القبول
  (model ثم agent يعتمد `$model.text`) تنجح عبر منسّق عميل
  في `tests.test_orchestration`، وهدف planner بنموذج في
  `tests.test_security_connectors_ops`؛ ناتج النموذج يبقى
  موسومًا `untrusted` قبل دخول وسائط التابع.
- **تقوية اختبار قبول D5 (تغيير موثق)**: D5 الأصلي لا يستطيع
  قتل طفرة `resume-trusts-mirror` إذا فشل تحميل MAC مغلقًا
  أولًا (طبقة مكررة)، وقبول أي رفض (MAC/attempt/blocked)
  يجعل `orchestration-mac-off` تنجو بفضل طبقة المحاولة.
  لذلك قُوّي D5 دون إضعاف: أُضيف سيناريو مرآة مسمومة بـMAC
  صالح (كتابة عبر المخزن بمفتاح النواة والنواة متوقفة،
  محاكاة لخلل كاتب داخل النواة) يجب ألا تُستعمل عند
  الاستئناف، وضُيّق سيناريو حقن SQLite إلى فشل تحميل يسمّي
  MAC (تصميم U3.3 المختار: التحميل يفشل مغلقًا). التشغيل
  الصادق للخطة صار جزءًا من D5 قبل التسميم والحقن.
- **الطفرات**: أُضيفت `record-rpc-exposed` (D4) و
  `task-succeeded-without-attempt` و`orchestration-mac-off` و
  `resume-trusts-mirror` (D5) إلى `tests/mutations.json`
  (42 إلى 46)؛ `python3 scripts/mutation-gate.py --only
  record-rpc-exposed --only task-succeeded-without-attempt
  --only orchestration-mac-off --only resume-trusts-mirror`
  أعطى `mutations: 4, survived: 0`. خط أساس Q7 للتخزين رُفع
  81 إلى 83 في التغيير نفسه (رفعا `StorageError` جديدان
  لفشل عمود MAC الغائب مغلقًا، تحرسهما
  `orchestration-mac-off`). ملفا `kernel/server.py` و
  `kernel/client.py` المقفلان تغيّرا فرفع ABI إلى 8
  (`kernel.lock`/`KERNEL_ABI`/`docs/KERNEL_CHANGES.md`).
- **أرقام التحقق** (أوامرها في تقرير الشريحة):
  `test_round4` كاملًا 13 اختبارًا: D4/D5 خضراوان وبقية
  الحمراء كما هي (`FAILED (failures=9, errors=2)`)؛
  `tests.adversarial.test_round3` كاملة 26/26؛
  `test_orchestration`+`test_orchestrator_explainable`+
  `test_persistence` ‏36/36؛ وحزمة خدمة/عمال/نطاقات/
  موصلات/تنفيذ/chaos ‏123/123؛ و`tests.invariants` ‏13/13؛
  والحزمة كاملة `PYTHONPATH=src python3 -m unittest discover
  -s tests` ‏489 اختبارًا بلا فشل خارج حمراء الجولة الرابعة
  المتبقية (`FAILED (failures=9, errors=2)` هي D1–D3 و
  D6–D13 عدا D4/D5 الخضراوين).

## U1+U2 — لا يُمثَّل إنسان إلا بإذنه + مساحة أسماء هوية واحدة (منفذتان محليًا)

- **U1 الربط**: في `ActorBindingRegistry.bind` حُذف `is_owner`
  لنوعي `human`/`user`؛ الشرط الوحيد `is_self` (الموقّع هو
  الفاعل نفسه بنفس النوع ومبدأ مسجل نشط غير
  `simulated_legacy`)، والرفض حرفيًا «human actor binding
  requires the human's own envelope». الإنسان غير المسجل (أو
  بنوع مختلف أو مبطَل) يرفض مسمّيًا `human` و`registered`.
  المالك يربط فقط `agent`/`system`/`company`/`team`. الربط
  المحاكى (`bind_simulated`) لا يمثّل إنسانًا أبدًا.
- **U1 الانتهاء والإبطال**: ربط الإنسان `expires_at` إلزامي
  ومستقبلي، حدّه الأقصى 24 ساعة افتراضيًا؛ الضبط الأطول فقط
  بحقل `human_binding_max_hours` موقّع في ظرف الإنسان نفسه
  (سقف مطلق 720 ساعة حتى لا يصير الرضا أبديًا)، ويظهر في سجل
  الربط مع `created_by` هو الإنسان. التنفيذ بربط منتهٍ (أو
  ربط إنسان قديم بلا انتهاء) يرفض مسمّيًا الانتهاء. الإبطال
  برسالة `actor_binding_revoke`: ربط الإنسان بظرف الإنسان
  وحده (المالك وحده لا يستطيع)، أو بإبطال مبدئه
  (`principal_revoke` يحذف ربطاته ولا تُبعث بإعادة التسجيل)؛
  ربط الآلة بظرف المالك. أي إنسان مسجل يستطيع نقل هذه
  الرسائل؛ السلطة هي الظرف الداخلي لا دور النقل. حدث التدقيق
  `actor_binding.human_consented` يحمل `envelope_digest` بصمة
  ظرف الإنسان و`expires_at` والسقف الموقّع.
- **U2 الفهرس**: `kernel/identities.py` فهرس `identities` في
  النواة، صفوفه بـMAC النواة في التخزين (جدول إضافي على schema
  v4، يتحقق عند الفتح القابل للكتابة ويفشل مغلقًا عند العبث).
  النواة تمرّر الفهرس نفسه إلى تسجيل المبادئ وربط الفاعلين،
  وكلاهما يفحص ويطالب: اسم موجود بنوع مختلف يرفض حرفيًا
  «identity id already exists with kind <النوع الفعلي>» في
  الربط والتسجيل معًا، والنوع المطالَب ثابت حتى بعد الإبطال.
- **U2 الهجرة والحل**: عند بناء الفهرس فوق حالة قائمة تُرصد
  المبادئ النشطة وربطات الفاعلين الموجودة؛ الاسم بنوعين
  يُعلَّم `identity_conflict` في الفهرس وفي
  `status.identity_conflicts` وملخص التخزين، ويرفض كل تنفيذ
  وربط وتسجيل باسمه حتى يُحل برسالة
  `identity_conflict_resolve` (أو `uao actor resolve-conflict`)
  بظرف المالك وظرف الإنسان المعني معًا على النوع المختار من
  النوعين المتصادمين؛ الحل يحذف ربطات النوع الخاسر ويبطل
  مبدأه إن وجد، ويدقّق `identity_conflict.resolved` ببصمتي
  الظرفين، فلا يبعث التصادم عند إعادة التشغيل. **STOP صريح**:
  تصادم طرفه البشري بلا مبدأ إنسان مسجل نشط (ربط «شبح» من قبل
  U1) لا يمكن حلّه — لا أحد يرضى عن ذلك الإنسان — فيبقى
  التنفيذ باسمه مرفوضًا مغلقًا ولا يُخفَّض بصمت؛ اختباره
  `test_ghost_conflict_cannot_be_resolved`.
- **تجهيزات اختبار هاجرت لا ضعفت**: `test_service_workers` و
  `test_release_service` كانتا تربطان بشرًا غير مسجلين بظرف
  المالك (الممارسة الملغاة نفسها)؛ صارتا تسجّلان كل إنسان
  مبدأً ويربط نفسه بظرفه مع انتهاء. لم يُغيَّر أي اختبار قبول.
- **الطفرات**: أُضيفت `owner-binds-human` (قبول `is_owner`
  للإنسان، يقتلها D1) و`identity-namespace-off` (تخطي فحص
  فهرس الهويات في `kernel/identities.py` — موضع الفهرس الفعلي
  بدل `actor_bindings`/`principals` في جدول التوجيه، يقتلها
  D3) إلى `tests/mutations.json` (46 إلى 48)؛
  `python3 scripts/mutation-gate.py --only owner-binds-human
  --only identity-namespace-off` أعطى `mutations: 2, survived: 0`
  مع clean-ok للقاتلين. ملفات نواة مقفلة تغيّرت
  (`actor_bindings`/`principals`/`core`/`client`/`server`)
  وأُضيف `identities.py` إلى القفل، فرفع ABI إلى 9
  (`kernel.lock`/`KERNEL_ABI`/`docs/KERNEL_CHANGES.md`).
- **أرقام التحقق** (أوامرها في تقرير الشريحة):
  `test_round4` كاملًا 13 اختبارًا: D1–D5 وD13 خضراء وبقية
  الحمراء مراحل لم تُنفذ (`FAILED (failures=5, errors=2)` هي
  D6–D9 وD11 فشلًا وD10/D12 خطأً)؛
  `tests.adversarial.test_round3` كاملة 26/26؛
  `tests.test_identity_namespace` الجديد 12/12؛
  inbox ‏(`test_inbox_sod`+`test_contracts_inbox`) ‏32/32؛
  `tests.invariants.test_invariants` ‏13/13؛
  `test_orchestration`+`test_persistence` ‏29/29؛
  `test_service_workers`+`test_release_service` ‏34/34؛
  والحزمة كاملة `PYTHONPATH=src python3 -m unittest discover
  -s tests` ‏501 اختبارًا بلا فشل خارج حمراء المراحل غير
  المنفذة (`FAILED (failures=5, errors=2)` هي D6–D9 وD11
  وD10/D12 فقط).

## U6 — جلسة الفاعل: الحامل يحمل والفاعل يثبت (منفذة محليًا)

- **الفتح بالإثبات**: رسالة `actor_session_open` (دور `runtime`)
  بالحقول المتعاقد عليها (`actor_id`/`bound_runtime_principal`/
  `context_id`/`grant_id`/`plan_digest`/`envelope`)، حيث
  `plan_digest` بصمة الحقول الأربعة والظرف (غرض
  `actor_session_open`) يوقّع الحقول الخمسة نفسها. الإنسان
  بظرفه هو، والوكيل/الآلة بظرف المالك البشري على الخطة؛ بلا
  ظرف أو بظرف الغلاف أو بظرف غير مالك رفض يسمّي الظرف/الإثبات.
  قبل استهلاك أي nonce يُتحقق: الناقل هو `bound_runtime_principal`
  المسمى، الفاعل مربوط به، السياق مسجل، والمنحة موجودة في دفتر
  النواة وتسمّي الفاعل والسياق (أو بلا سياق لمنحة خطة/جذر
  تضيّقها الجلسة إلى `context_id`).
- **الجلسة**: قصيرة العمر (افتراضي 15 دقيقة، سقف ساعة، وتُقصّ
  بانتهاء المنحة/ربط الإنسان/الأب)، مربوطة
  `(actor_id, bound_runtime, context_id, grant_id)`، تعيد
  `session_id` و`session_key` عشوائيًا 64 hex مرة واحدة
  و`expires_at`، وقابلة لإعادة الاستعمال ضمن عمرها. التخزين في
  ذاكرة النواة فقط: المفتاح ملفوف بمفتاح لفّ عابر للنواة
  (HMAC stream + tag) مع MAC لسجل الجلسة، ولا يُحفظ الخام؛
  إعادة تشغيل النواة تنهي كل الجلسات. `status.actor_sessions`
  يعرض العدد الحي فقط.
- **الاستعمال**: `execute` و`approval_request` و`action_digest`
  باسم فاعل تتطلب `session_id` و`session_mac`
  (HMAC-SHA256 hex بمفتاح `bytes.fromhex(session_key)` على
  `digest(payload_without_session_mac)`) فوق توقيع الغلاف. بلا
  جلسة: «actor session required»؛ جلسة فاعل/غلاف/سياق آخر أو
  منحة ليست المنحة/سلفها: «actor session does not match actor»
  قبل تسجيل أي محاولة؛ المنحة الفرعية المتحدرة من منحة الجلسة
  تضييق مسموح (شكل المنسق: جلسة على منحة الخطة وتنفيذ بمنحة
  مهمة فرعية). جلسة منتهية/مغلقة/مجهولة أو MAC خاطئ ترفض.
  طلب موافقة بلا فاعل مسمى يبقى طلب الغلاف باسم نفسه
  (`requested_by` هو الموقّع) ولا يحتاج جلسة فاعل؛ تسمية فاعل
  تفرض جلسته.
- **الاشتقاق الفرعي**: جلسة فرعية تُشتق فقط من أب حي بـMAC
  مفتاح الأب على حقول الاشتقاق، بنفس الفاعل، وإلى منحة
  متحدرة حصرًا من منحة الأب، وبانتهاء لا يتجاوز الأب؛ لا
  إصدار فرعي بلا أب أو بلا إثبات. **STOP موثق**: سير
  `workflow-verify` الفرعي داخل النواة على الملف غير المحاكى
  لا يستطيع الاشتقاق من جلسة الأب كما هي المنح اليوم — منحة
  مهمة الـworkflow فرعية أحادية العملية (`workflow.verify`،
  `max_calls=1`) لا تضيّق إلى عمليات المهام الفرعية، وتوسيعها
  ممنوع — فيبقى المسار مغلقًا فاشلًا على `universal-service`
  كما كان موثقًا (يحتاج تسجيل `runtime:kernel-workflow` وربط
  الفاعل ومنحة جذر للخطة الفرعية وإثبات جلسة مالك/إنسان)،
  ويعمل في المحاكاة بإثبات محاكاة موسوم. لا تخفيض صامت.
- **التدقيق والإغلاق**: `actor_session.opened`/
  `actor_session.closed` مع `proof_digest` بصمة الإثبات (و
  `opened_simulated` للمحاكاة)، ورسالة `actor_session_close`
  صريحة بمفتاح الجلسة؛ الانتهاء يُدقّق إغلاقًا عند أول استعمال
  بعده.
- **المسارات الداخلية**: المنسق يفتح جلسة لكل محاولة مهمة
  (فاتح مالك/إنسان عبر `client_orchestrator` بتوقيعه الحالي
  مضافًا إليه `session_signer` اختياري للفاعل الإنسان، أو
  إثبات محاكاة موسوم على النواة المحاكاة) ويغلقها صراحة؛
  الخدمة والعمال يمرّان بـ`client_orchestrator` نفسه؛
  demo/plan-demo وcluster/benchmark عبر عميل النواة بجلسات
  محاكاة موسومة. إثبات المحاكاة حقل في جداول المحاكاة فقط
  فيُرفض `unknown field` في غير المحاكى. البوابة المباشرة
  (`gateway.execute`) باقية داخل عملية النواة/أنظمة محاكاة
  موسومة فقط؛ التنفيذ غير المحاكى لا يمر إلا برسالة النواة
  وبوابة الجلسة. بلا فاتح جلسة على نواة غير محاكاة يفشل
  المنسق مغلقًا قبل التنفيذ. تجهيزتا T3 الصادقة في `test_round3.py` وR8 في
  `test_round2.py` هاجرتا لفتح جلسة (بظرف المالك/محاكاة
  موسومة؛ هجمات T3 بلا جلسة باقية ترفض لأسبابها المسماة) —
  لا إضعاف قبول.
- **حد الجلسة الصادق** في `docs/SECURITY.md`: مكوّن يقرأ ذاكرة
  العملية كلها يرى الجلسات الحيّة؛ الضمان يحدّ النطاق والزمن
  ولا يلغي الثقة بالعملية.
- **الطفرات**: أُضيفت `session-actor-mismatch-allowed` (D10) و
  `session-optional` (D11) و`session-minted-by-runtime` (D12)
  إلى `tests/mutations.json` (48 إلى 51)؛
  `python3 scripts/mutation-gate.py --only
  session-actor-mismatch-allowed --only session-optional --only
  session-minted-by-runtime` أعطى `mutations: 3, survived: 0`
  مع clean-ok للقاتلات. خط أساس Q7 لـ`kernel/client.py` رُفع
  10 إلى 11 في التغيير نفسه (رفع `IdentityError` جديد لفتح
  جلسة بلا موقّع إثبات، تحرسه طفرات الجلسة). ملفا
  `kernel/client.py` و`kernel/server.py` المقفلان تغيّرا فرفع
  ABI إلى 10 (`kernel.lock`/`KERNEL_ABI`/
  `docs/KERNEL_CHANGES.md`).
- **أرقام التحقق** (أوامرها في تقرير الشريحة): D10–D12 خضراء
  منفردة؛ `test_round4` كاملًا 13 اختبارًا: D1–D5 وD10–D13
  خضراء والحمراء D6–D9 فقط (`FAILED (failures=4)`، مراحل
  U4/U5)؛ `tests.adversarial.test_round3` كاملة 26/26؛
  `tests.test_actor_sessions` الجديد 12/12؛ منسق/شرح/حفظ/
  هوية/جلسات/ثوابت 73/73؛ خدمة/عمال/إصدار 34/34؛
  `uao demo` و`uao plan-demo` ناجحان عبر عملية النواة
  (workflow الفرعي ناجح في المحاكاة)؛ والحزمة كاملة
  `PYTHONPATH=src python3 -m unittest discover -s tests`
  513 اختبارًا بلا فشل خارج حمراء المراحل غير المنفذة (`FAILED (failures=4)` هي D6–D9 فقط).

## U5+U4 — حراسة مفاتيح الأغلفة + درجات الاستقلال بأسمائها (منفذتان محليًا)

- **U5 تسجيل الأغلفة**: تسجيل `runtime:*`/`cli:*` على نواة غير
  محاكاة يتطلب `os_uid` مربوطًا بظرف التسجيل، أو
  `--no-peercred` معلَنًا مربوطًا بالظرف نفسه (اجتماعهما
  تناقض مرفوض)؛ المعلَنون والقدامى بلا `os_uid` يظهرون في
  `status.wrappers_without_peercred` ويجعلون بند
  `wrapper_peercred` في gate أصفر (warn/yellow) يسمّي الغلاف
  وpeercred. تجهيزات اختبار كانت تسجّل أغلفة بلا `os_uid`
  هاجرت إلى `os_uid` عملية الاختبار نفسها
  (`tests/_support.py` وخدمة/عمال وإصدار وهوية وجلسات
  وround3 وb3s وعقود inbox) — هجرة لا إضعاف قبول.
- **U5 مفاتيح الأغلفة**: `principal_key_file(state, principal)`
  يحلّ تحت `UAO_WRAPPER_KEY_DIR` أو خيار `wrapper_key_dir`
  صريح، وافتراضيًا في مجلد `wrapper-keys` بجوار مجلد الحالة
  لا داخله على غير المحاكى (المحاكى يحتفظ بمساره الموسوم).
  `connect_or_launch_kernel` ومسارا الاتصال/الإطلاق تحته
  يرفضون البدء بمفتاح غلاف داخل مجلد الحالة قبل إنشاء أي
  عملية (لا يتيمة) برسالة تسمّي «wrapper key» ومجلد الحالة،
  والخادم يرفض ثانية عند الإطلاق المباشر.
- **U4 الدرجات**: `approval_independence` إحدى `simulated` أو
  `single_operator` أو `quorum_declared` أو
  `quorum_os_separated` فقط في كل المخرجات (init/status/سجل
  موافقة/inbox/release-check/STATUS وملخص التخزين وgate)؛
  `deployment_mode: quorum` بقي اسم وضع التسجيل الداخلي
  (قاعدة k-of-n) لا درجة استقلال، ولا يظهر قيمةً
  لـ`approval_independence` في أي موضع. سجل موافقة قديم
  بتسمية مجرّدة يُحمَّل `quorum_declared`.
- **U4 الطقس الواحد**: `init --founding-admin` في الأمر نفسه
  يعطي `quorum_declared` حتمًا مع التحذير الحرفي «النِصاب
  مُعلَن من طقس واحد؛ الاستقلال غير مُثبت» في `sod_warning_ar`
  وبند `sod_independence` أصفر (warn/yellow) في gate.
  تأكيد T8 في `test_round3.py` الذي كان يتوقع التسمية
  المجرّدة حُدّث إلى `quorum_declared` — عقد U4 ينسخ تسمية
  T8، لا إضعاف فحص.
- **U4 الانضمام**: `uao admin join --state S --id ID
  --controller C --key-file K --kernel-key-file KK
  [--kind human]` بلا `--by`: المؤسس الثاني بنفسه بمفتاح
  ولّده، بظرف ذاتي عبر مقبس النواة، والنواة تسجّل `os_uid`
  من `SO_PEERCRED` (لا حقل uid في الحمولة أصلًا؛ إرساله
  `unknown field`). التقرير يحمل `principal` و`os_uid`
  و`approval_independence` و`sod_warning_ar`. الانضمام مفتوح
  فقط حتى يكتمل النِصاب المؤسس في وضع quorum غير المحاكى؛
  بعده أو في `single_operator` أو بلا peercred يُرفض. التحكم
  بأذونات المقبس أثناء نافذة التأسيس جزء من الطقس وموثق في
  `docs/DEPLOYMENT_KERNEL.md`. uid المؤسس الأول نفسه يبقى
  `quorum_declared`؛ وuid مختلف مثبت يعطي
  `quorum_os_separated` بشرط أن يكون uid الأول مثبتًا أيضًا
  (عملية init نفسها ركضت به: `init_process`؛ الادعاء وحده
  `declared` لا يثبت). **STOP**: المسار الإيجابي لا يُختبر
  بتزييف uid؛ أمر إعادة إنتاجه اليدوي بمستخدمين حقيقيين في
  `docs/DEPLOYMENT_KERNEL.md` (init بـ`--os-uid` المؤسس الأول
  ثم join من الثاني ثم gate-report).
- **U4 سجلات الاعتماد**: كل سجل موافقة يحمل الدرجة الفعلية
  وقت الاعتماد (تُحدَّث عند `approve` لا الطلب فقط)، وأحداث
  inbox تحمل درجة وقت البوابة؛ `status` و`inbox status`
  و`release-check` (درجة حالة القبول الفعلية من ملخص gate)
  يعرضونها. جملة `SECURITY.md` الحرفية: «البرمجيات لا تثبت
  أن مفتاحين في يدين مختلفتين؛ أعلى ما تثبته هذه النسخة هو
  فصل مستخدمي نظام التشغيل.»
- **الطفرات**: أُضيفت `wrapper-os-uid-optional` (D8) و
  `wrapper-key-in-state-dir` (D9) و
  `independence-label-collapse` (D6) و`join-peercred-off`
  (D7) إلى `tests/mutations.json` (51 إلى 55، فوق حد 54)؛
  `python3 scripts/mutation-gate.py --only
  wrapper-os-uid-optional --only wrapper-key-in-state-dir
  --only independence-label-collapse --only join-peercred-off`
  أعطى `mutations: 4, survived: 0` مع clean-ok للقاتلات.
  رفض D9 مزدوج الطبقة (عميل وخادم) فطفرته تستهدف حلّ مفتاح
  الغلاف داخل مجلد الحالة متجاهلًا `UAO_WRAPPER_KEY_DIR`،
  ويقتلها D9 عند تأكيد حلّ المسار — موثق في الطفرة نفسها.
  خطوط أساس Q7 رُفعت في التغيير نفسه للملفات ذات الرفعات
  الجديدة المحروسة بهذه الطفرات (principals 33→47،
  client 11→12، server 8→12). ملفات نواة مقفلة تغيّرت
  (principals/client/server/core/security) فرفع ABI إلى 11
  (`kernel.lock`/`KERNEL_ABI`/`docs/KERNEL_CHANGES.md`).
- **أرقام التحقق** (أوامرها في تقرير الشريحة):
  `tests.adversarial.test_round4` كاملة 13/13 خضراء؛
  `tests.adversarial.test_round3` كاملة 26/26؛
  `tests.adversarial.test_round2` كاملة 16/16؛
  `tests.test_independence_grades` الجديد 15/15؛ والحزمة
  كاملة `PYTHONPATH=src python3 -m unittest discover -s
  tests` ‏528 اختبارًا OK (513 + 15 جديدة)؛ وطفرات الشريحة
  الأربع `--only` ‏`mutations: 4, survived: 0`.
- **حد معلن**: كتلة STATUS المولّدة حُدّثت فيها تسمية
  الدرجة فقط لإزالة المجرّدة؛ إعادة توليدها كاملة من
  release-check جديد هي U7، فأرقامها ما تزال لقطة الإصدار
  السابق حتى تلك الشريحة.

## حدود لا تُخفى

الاكتمال محلي على مضيف واحد ضمن النطاق المختبر فقط. HMAC
متماثل والنواة موثوقة بالكامل
(`trust_model: kernel_fully_trusted_hmac`) كما هو معلن.
البرمجيات لا تثبت أن مفتاحين في يدين مختلفتين؛ أعلى درجة
هنا فصل مستخدمي نظام التشغيل، ومسارها الإيجابي لا يُختبر
بتزييف uid. لا ادعاء اكتمال ولا إغلاق S0-013.

## U7 — الحقيقة المعلنة والتحقق النهائي (0.7.0)

- رُفع الإصدار إلى 0.7.0 وCHANGELOG وREADME؛ كتلة STATUS
  مولّدة من `release.json` فقط (`scripts/gen-status.py
  --write`) وتشمل `approval_independence` بدرجتها الفعلية
  لحالة قبول الفحص و`wrappers_without_peercred: none` و
  `trust_model: kernel_fully_trusted_hmac`؛
  `scripts/check-status-truth.py` يتحقق منها كلها.
- `./scripts/release-check.sh --out release.json` ← ناجح:
  528 اختبارًا، تقييم 14/14، حجم 2100 مكوّن و450/500،
  فوضى 9/9، عنقود 24/24، بوابات تصليب ناجحة. أول تشغيل
  فشل باختبار تجهيزة STATUS (حقل wrappers الجديد) وبخطوط
  أساس رفعات أمنية جديدة؛ أُصلحا بتقوية التجهيزة ورفع
  خطوط الأساس مع طفراتها الحارسة، ثم نجح كاملًا.
- `python3 scripts/mutation-gate.py` ← 55 طفرة؛ أول تشغيل
  كامل أظهر 3 طفرات قديمة انزاحت نصوصها (actor-binding-off،
  requested-by-from-payload، kernel-key-location-off) فحُدّثت
  إلى الكود الحالي وقُتلت بـ`--only` ‏(3، 0 ناجية)، وبوابة
  التصليب في release-check الناجح تؤكد 55 و0 ناجية واسم
  قاتل لكل طفرة.
- `PYTHONPATH=src python3 tests/adversarial/scripts/round4/b5.py`
  ← X1b وX2 وX2b وX3 وX5c كلها REFUSED.
  `quorum.py` ← `approval_independence: quorum_declared`
  مع التحذير العربي الحرفي و`STEP quorum-label: REFUSED`.
- `rg '"record_save"|"records_load"' src/uao/kernel_host.py`
  لا يظهر إلا في `_SIMULATED_RPC_ROLES`/حقول المحاكاة
  ومعالج يرفض في غير المحاكى؛ و`rg '"quorum"' src/uao`
  لا يظهر إلا `deployment_mode` الداخلي، لا قيمة
  `approval_independence`.
- جملتا الحد الصادق في `docs/SECURITY.md`: حد إثبات
  الاستقلال وحد جلسة الفاعل داخل عملية واحدة.
- STOPات باقية معلنة: تصادم هوية الشبح لا يُحل بلا إنسان
  مسجل؛ مسار `quorum_os_separated` الإيجابي يدوي بمستخدمي
  نظام حقيقيين (لا تزييف uid)؛ صفوف ما قبل U3 غير الموقعة
  تفشل مغلقة بلا ترحيل موقّع. انحراف U0 بقرار مالك صريح
  كما في رأس هذا الملف؛ لا commit ولا push من المنفذ،
  والترخيص قرار مالك لم يُخترع.
