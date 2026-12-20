# التوجيه السادس — تنفيذ الجولة السادسة (الدليل الذي لا يرى الغياب ليس دليلًا)

> سجل تاريخي مؤرخ بجولته وإصداره المذكورين في رأسه: عبارات حالة النشر/الالتزام فيه تصف زمن تلك الجولة وتعليماتها، ولا تدّعي حالة حالية للمشروع (H-01).

المرجع: التوجيه السادس للمدقق المستقل على `2620021`
(الإصدار 0.8.0، 548 اختبارًا)، بملحقيه `d1.py` (X1) و`d2.py`
(X2). قرار المالك القائم: تنفيذ محلي فقط؛ لا commit/push من
المنفّذ، ولا LICENSE مخترع، مكتبة قياسية فقط، ولا إضعاف
لقبول الجولات 2–5 إلا تعديل `arrange()` موثق هنا.

## جدول المراحل

| المرحلة | الموضوع | الحالة |
|---|---|---|
| Q0 | أحمر للسبب الصحيح + ملف القبول F1–F11 | **منجزة** (هذه الشريحة)؛ انظر أدناه |
| Q1 | جلسة الخطة لا تخرج من الخطة (X2) | **منجزة** (الشريحة 2)؛ F1/F2 و`d2.py` خضراء |
| Q2 | تحقق خارجي يرى الغياب (X1) | **منجزة** (الشريحة 3)؛ F3–F6 و`d1.py` خضراء |
| Q3 | كل توقيع بشري عبر طبقة واحدة (X3) | **منجزة** (الشريحة 4)؛ F7 خضراء، STOP واحد معلن `admin_join` |
| Q4 | `trust_model` يُحسب ولا يُكتب (X3) | **منجزة** (الشريحة 4)؛ F8 خضراء |
| Q5 | جدول سلطة قابل للتنفيذ (X4) | **منجزة** (الشريحة 2)؛ F11 خضراء، وما كشفه وأُصلح أدناه |
| Q6 | سحب وثيقة الاعتماد (X5) | **منجزة** (الشريحة 4)؛ F9 خضراء و`authority_fields_unattacked=0` |
| Q7 | تشديد المتحقق والمرساة (X6/X7) | **منجزة** (الشريحة 3)؛ F10 وF5 خضراوان |
| Q8 | الحقيقة المعلنة | **منجزة** (الشريحة 5)؛ إصدار 0.9.0، طفرات 90، انظر أدناه |

الترتيب المعتمد (قسم 5 من التوجيه): Q0، ثم Q1، ثم Q5، ثم
Q2، ثم Q3 فـQ4، ثم Q6 فـQ7، ثم Q8 وبوابة الطفرات
و`release-check` والتقرير.

## Q0 — ما نُفّذ

- `tests/adversarial/test_round6.py`: حالات F1–F11 كاملة
  عبر عملية نواة حقيقية على `universal-service` بالإعداد
  الصادق نفسه في `test_round5.py` (تركيب لا وراثة، حتى لا
  تُجمع حالات E مرتين). كل حالة تفصل `arrange()` — بأشكال
  رسائل/أوامر موجودة على أساس 0.8.0 وعلى HEAD، مع فرع
  معلن يفحص `KERNEL_ABI` حيث تغيّر الشكل — عن خطوة
  الهجوم/المتوقع، وتتحقق من نجاح الإعداد بـ
  `assertArranged(...)` داخل `self.arranged()`؛ فشل
  الإعداد يطبع `SETUP_ERROR` ولا يُحتسب أحمر. لا
  `SETUP_ERROR` معلن في رأس الملف
  (`declared-setup-error: none`).
- العقود التي يثبّتها ملف القبول لمراحل Q1–Q8 مكتوبة في
  رأسه حرفيًا: رسالة الرفض في F1/F2، حقول تقرير
  `verify-external` (`chain_events`، `backed_ed25519`،
  `hmac_backed_human_artifacts`، `unbacked`) وخيارا
  `--allow-hmac-humans` (النتيجة `ok_with_declared_hmac:
  true` لا `ok: true`) و`--anchor`، أمرا
  `uao audit anchor sign` و`uao sign`، رسالة
  `plan_approval_revoke` وحمولة ظرفها، `status.hmac_humans`
  مع `mixed_hmac_humans_present`، وعمودا `when`/`otherwise`
  ووصفة `mutate` في جدول السلطة مع هجمات مولّدة في
  `tests/kernel/test_authority_attacks.py` بعدد لا يقل عن
  الحقول المقارنة + شروط المقارنة.
- `tests/adversarial/scripts/round6/d1.py` و`d2.py`:
  نسختا الملحقين بإعادة بناء معلنة في رأس كل ملف،
  مكيّفتين للشجرة المحلية (جذر المستودع من موضع الملف،
  `PYTHONPATH` لعمليات النواة الفرعية). كل منهما يطبع
  حكمًا (`REFUSED`/`ATTACK_ACCEPTED`) ويخرج بـ0 عند
  النتيجة الآمنة و1 عند قبول الهجوم. على 0.8.0 كلاهما
  `ATTACK_ACCEPTED` كما وثّق المدقق: d2 تنجح محاولتاه
  الأوليان بمعاملات `EVIL-OFFPLAN-*`، وd1 يعيد
  `ok: true` بعد حذف وثيقة الاعتماد وبعد اختلاق حدث
  `grant.issued`.
- `scripts/red-proof.sh`: يقبل وسيط commit/جولة
  (`2620021`/`6` للجولة 6، `3a059d1`/`5` للجولة 5)،
  يشغّل كل حالة وحدها ضد `src` الأساس، ويصنّفها
  `ATTACK_ACCEPTED` أو `SETUP_ERROR` أو `PASS_ON_BASE`،
  ويفشل (خروج غير صفري) إن وُجد `PASS_ON_BASE` أو
  `SETUP_ERROR` غير معلن في رأس ملف القبول بصيغة
  `declared-setup-error: F7 <السبب>`. آلية الأساس كما
  كانت: worktree حقيقي إن وُجد commit الأساس في تاريخ
  git المحلي، وإلا `UAO_RED_PROOF_BASE_SRC` لنسخة `src`
  أساسية نقية مع تسجيل الاستبدال في الدليل؛ وبغياب
  الاثنين يرفض بخروج 2 دون لمس ملف الدليل.
- الدليل الأحمر للجولة 6 في `docs/evidence/round6-red.txt`:
  شُغّل ضد نسخة `src` النقية للأساس 0.8.0 المحفوظة قبل أي
  تعديل، وكانت F1–F11 كلها `ATTACK_ACCEPTED` (11/11)، بلا
  أي `SETUP_ERROR`. إعادة الإنتاج:

  ```sh
  UAO_RED_PROOF_BASE_SRC=/tmp/uao-base-080-src \
      scripts/red-proof.sh 2620021
  ```

## Q1 — ما نُفّذ (X2)

- منحة وثيقة الاعتماد تحمل `plan_bound: <plan_id>` في سجلها
  المحمي بـMAC (`DelegationGrant.plan_bound` داخل
  `grant_digest` وحمولة صف `grants` الموقعة بـMAC في
  `storage.load_grants`/`save_grant`)، وكل تفويض فرعي يرثه
  في `issue_child` ولا يستطيع إسقاطه؛ المنحة الجذرية
  القديمة قبل الجولة 6 تُربط أيضًا عبر سجل وثيقة الاعتماد
  الذي يسمي سلفها، فحذف صف الوثيقة لا يفك قيد جلسة قائمة.
- الجلسة المفتوحة بـ`plan_approval_id` أو على منحة
  `plan_bound` أو المشتقة من جلسة مقيّدة تحمل `plan_id` في
  سجلها المحمي بـMAC (`_ActorSession.plan_id`).
- `execute` لجلسة/منحة/سلف مقيّد يشترط `plan_id` مساويًا
  للقيمة المقيّدة و`task_id` منها، وإلا رفض قبل أي محاولة
  برسالة «session opened from plan approval executes plan
  tasks only»؛ الشرط صريح في `_validate_plan_task_execute`
  (`bound_plan_id`) فلا تعود `None` مرورًا لجلسة مقيّدة.
- التنفيذ الحر خارج خطة لجلسة ظرف بشري مباشر على منحة غير
  مقيّدة فقط، مكتوب صراحة في `docs/SECURITY.md`.
- تحقق: F1 وF2 خضراوان، و`tests/adversarial/scripts/round6/d2.py`
  يخرج 0 وكل محاولاته الأربع `REFUSED` بالرسالة أعلاه.

## Q5 — ما نُفّذ (X4) وما كشفه وأُصلح

- `src/uao/kernel/authority_table.py`: عمودا `when`/
  `otherwise` لكل حقل `compared` في الجدول كله (107 حقول)،
  ووصفة `mutate` لكل حقل `compared` في رسائل السلطة العشر
  (59 حقلًا؛ `principal_enroll` صفها `enroll`،
  `reconcile_resolve` صفها `reconcile`، `grant_delegate`
  صفها `grant_issue_child`)، و20 شرطًا مشروطًا
  (`when != always`) لكل منها حارس `otherwise`.
  صف `plan_approval_revoke` كُتب بحقليه ووصفتيه المعلنتين
  «pending Q6» وعُدّا في `status.authority_fields_unattacked`
  (=2) حتى Q6؛ في الشريحة 4 فُعّلت الوصفتان هجومين مولّدين
  وصار العدد 0 (انظر Q6 أدناه).
- `tests/kernel/test_authority_attacks.py`: يولّد من الجدول
  هجومًا عبر عملية نواة حقيقية (`universal-service`، إعداد
  صادق مشترك) لكل حقل `mutate` (59 + وثيقة
  `plan_approval_register`) وهجوم إسقاط شرط لكل `when`
  مشروط (20)؛ المجموع 82 اختبارًا مع اختباري تغطية/pending.
  غياب معالج لأي حقل يُفشل المجموعة ولا يتخطاها.
- `tests/kernel/test_authority_table.py`: يفشل `when` مشروط
  بلا `otherwise` (مع حالتين تركيبيتين)، والاختبار القاتل
  المسمى يجب أن يحتوي جسمه اسم الرسالة والحقل (فحص نصي
  معلن أضعف من التوليد)؛ صُححت العلاقات الخاطئة كلها ومنها
  `actor_bind.expires_at` (كانت منسوبة لاختبار انتهاء منحة،
  وصارت هجومها المولّد الخاص الذي يمدّ `expires_at` بعد
  توقيع ظرف الربط). بقية الرسائل لها اختبارات قاتلة مسماة
  حقيقية في `tests/kernel/test_authority_named_checks.py`
  (48 اختبارًا عبر النواة نفسها). أُعيد تصنيف بصدق:
  مدخلات بصمة `action_digest` صارت `recomputed` ومفاتيح
  بحث `has_attempt` صارت `ledger`، فلم تعد تدّعي مقارنة
  لا تحدث.
- **ما كشفته الهجمات المولّدة/تصميمها وأُصلح في هذه الشريحة:**
  1. `execute.budget_cost` كان يسميه الحامل فيستطيع تخفيض
     كلفة ميزانية الوثيقة/المنحة إلى 1 لعملية غالية؛ صارت
     الكلفة مشتقة في النواة من كتالوجها
     (`ceil(cost_units)`، 1 عند غياب spec) وأي قيمة حامل
     مخالفة تُرفض، ومحاسبة الوثيقة بالمشتقة.
  2. `execute.attempt_no` غير المحدود كان مفتاح تكرار
     جديدًا لإعادة تنفيذ مهمة استُنفدت محاولاتها الموقعة؛
     صار محدودًا بـ`retries+1` لمرحلتي execute/compensate،
     و`retries` نفسه محدود 0..10 في `plan_save` والتحقق.
  3. `task_phase`/`attempt_no` خارج خطة كانا يُتجاهلان
     صامتًا؛ صارا رفضًا صريحًا.
  4. مهمة capability بلا spec في الكتالوج كانت تتخطى فحص
     القدرة؛ صار غياب الـspec رفضًا حين يوجد كتالوج.
  5. `task_transition` كان يقبل زرع أدلة
     (`attempt_id`/`result_digest`/تعويض/`human_task_id`/
     `approval_id` مختلق) على مهمة pending/running ثم تُقرأ لاحقًا
     (حل مراجع `$task` من محاولة مزروعة، تثبيت مهمة بشرية
     للـpoll)؛ صار الزرع رفضًا، وحل المراجع يشترط مهمة
     succeeded/compensated ومحاولة تخص تلك المهمة بعينها،
     وعلامة `untrusted` تُشتق من نوع عملية المحاولة في
     الدفتر فلا تُنزع بتعديل حقول السجل، و
     `selected_operation`/`result_trust` على
     succeeded/compensated مشتقان من المحاولة، وحقول العرض
     محدودة (`attempts` بحد retries، `latency_ms`/`error`/
     `selection_reason`/`shortlist`/`selected_operation`
     بعمليات معروفة، `updated_at` مستقبلي مرفوض والسجل
     يُختم بزمن النواة).
  6. ظرف `enroll` على السلك لم يكن يربط `roles` إلا إن
     وُجدت ولم يربط `key_alg`/`public_key` أبدًا؛ حامل ظرف
     مدير لتسجيل حميد كان يستطيع إضافة owner/admin أو قلب
     `key_alg` إلى ed25519 في وضع single_operator. صار
     الربط إلزاميًا على السلك ومنتجا CLI يوقّعانه.
  7. حدود عرض/تلويث: `audit_note` (subject/payload)،
     `outcome_record` (عملية معروفة وقيم محدودة فلا تسميم
     درجات اختيار بعمليات مختلقة)، ملخص `approval_request`،
     و`inbox_stage` (`reason` للرفض فقط و`second_actor`
     للاعتماد فقط، لا تجاهل صامت).
- تحقق: F11 خضراء (الهجمات المولدة 82 ≥ 59+20)،
  و`test_authority_table` (4) و`test_authority_attacks` (82)
  و`test_authority_named_checks` (48) خضراء. الطفرات لم
  تُنفذ بعد (شريحة لاحقة كما في التكليف).


## Q2 — ما نُفّذ (X1)

- **حفظ الأثر عند الفعل:** جدول جديد `authority_artifacts`
  (صفوف MAC، إضافي على schema v4 كجداول T2/T3/U2؛ حالة قديمة
  تكتسبه فارغًا فتُسمّى أحداث سلطتها `unbacked` لا تُسند
  صامتًا). النواة تحفظ الظرف الموقّع خلف كل فعل سلطة بعد
  نجاحه والتحقق منه: تسجيل مبدأ (وكل ظرف نصاب)، انضمام مؤسس،
  تسجيل سياق، ربط فاعل وسحبه، سحب مبدأ، حل تعارض هوية، منحة
  جذر بظرف، جلسة بظرف بشري/مالك، موافقة طلب ورفضه، مصالحة
  بشهادة بشرية. وثيقة اعتماد الخطة كانت محفوظة أصلًا.
- **التصدير الكامل** (`audit.py:export_audit`): قراءة خام من
  SQLite بلا مفتاح نواة ولا ثقة MAC — كل أحداث التدقيق
  بـ`event_digest`/`previous_digest`/`occurred_at` من الأصل
  للرأس، صفوف المبادئ (id/kind/`key_alg`/`public_key`/roles/
  status/trust، بلا مادة مفتاح ملفوفة أبدًا)، وثائق الاعتماد،
  كل آثار السلطة بأظرفها، وصفوف السلطة الحية (منح، سياقات،
  ربط، موافقات، مصالحات). لا فرع ميت في المتحقق: كل نوع صف
  يُعالج، وصف مجهول فشل مسمّى لا تخطٍّ صامت (فرع
  `human_envelope` القديم صار يُغذّى ويُتحقق منه كأثر).
- **السلسلة:** `verify-external` يعيد حساب كل `event_digest`
  بتعريف `security.AuditLog` القانوني (sequence/event_type/
  actor/subject/payload/previous_digest/occurred_at) ويتحقق
  من التسلسل و`previous_digest` من الأصل؛ أي حذف/اختلاق/
  تعديل: «audit chain broken at sequence N» (F4).
- **المرساة:** `uao audit anchor sign --state S --signer ID
  --key-file owner-ssh-key --out anchor.json` يوقّع رأس
  السلسلة وعدد الأحداث بـSSHSIG نطاقه `uao-audit-anchor`
  (عبر OpenSSH في عملية المالك؛ لا موقّع Ed25519 في uao).
  `verify-external --anchor A` (قابل للتكرار) يفشل إن كان
  رأس التصدير أقدم من المرساة أو لا يحتوي رأسها في سلسلته:
  «export head is behind owner anchor» (F5). مراسي HMAC
  بخيار معلن فقط (`--anchor-alg hmac_local`، ومراسي
  `AnchorStore`/الافتراضية صارت موسومة `anchor_alg:
  hmac_local` عند الإنشاء)؛ المتحقق يسمّيها ولا يعدّها مرساة
  مالك، ولا تمر إلا مع `--allow-hmac-humans` معلنة.
- **الاكتمال من جهة الآثار:** جدول `AUTHORITY_EVENT_BACKING`
  في `audit.py` يربط نوع حدث السلطة بنوع سنده
  (`grant.issued`، `context.registered`، `actor.bound`/
  `actor_binding.created`/`human_consented`،
  `actor_session.opened`، `tool_call.intent_recorded` مع
  `approval_id`، `reconciliation.resolved`/`tool_call.reconciled`،
  `principal.enrolled`، وغيرها: تسجيل أول مدير، انضمام مؤسس،
  تدوير، سحب، تسجيل/سحب وثيقة، حل تعارض، والمتغيرات
  المحاكاة مسمّاة `simulated_unbacked`). اختبار
  (`tests/test_audit_external.py`) يمسح كل حرفيات
  `audit.append` في `src` ويفشل إن ظهر نوع حدث بلا سطر في
  الجدول أو في قائمة غير السلطة المعلنة. السند: أثر Ed25519
  من `allowed-signers` يربط الفعل بعينه (فحص ربط لكل نوع)،
  أو وثيقة اعتماد صالحة، أو منحة مسنودة كذلك (الفرعية ترث
  سند أصلها تكراريًا). بلا سند: «unbacked authority event
  grant.issued … issued_via plan_approval:<id> not found»
  (F3). صفوف السلطة الحية نفسها تُطلب سندًا أيضًا (منحة
  فرعية مختلقة، سياق/ربط/موافقة/مصالحة بلا أثر = unbacked
  مسمّى). مصالحة بـprobe تُعدّ `probe_backed` منفصلة.
- **التقرير:** `chain_events`/`backed_ed25519`/
  `hmac_backed_human_artifacts`/`unbacked` (+
  `superseded_hmac_artifacts`/`superseded_events`/
  `probe_backed`/`checked_human_artifacts`/`failures`/
  `hmac_artifacts` مسمّاة). `ok: true` فقط بانعدام
  `unbacked` وHMAC وانقطاع السلسلة وأي فشل؛
  `--allow-hmac-humans` يعطي `ok_with_declared_hmac: true`
  لا `ok: true` (F6: العدد 1 بالضبط).
- **قرار العد/التصدير (تنبيه شريحة 1، F6=1 وF7=0):** ظرف
  تسجيل/ربط فاعل/انضمام مؤسس موقّع HMAC من إنسان دوّر بعدها
  إلى Ed25519 أثر تاريخي مستبدَل بالتدوير: يُصدَّر علامة
  `superseded_by_rotation` (موقّع/نوع/موضوع/بصمة ظرف، بلا
  ظرف وبلا سلسلة خوارزمية) ويُعدّ في
  `superseded_hmac_artifacts` ويسند حدثه بوصفه مستبدَلًا —
  لا Ed25519 ولا HMAC حي ولا unbacked. آثار ممارسة السلطة
  (وثيقة اعتماد، منحة جذر، سياق، جلسة، موافقة طلب، مصالحة)
  لا تُستبدل أبدًا: مُورست بـHMAC فتبقى مسمّاة HMAC. المدير
  المؤسس بلا ظرف تسجيل: مدوَّرًا مستبدَل، وباقيًا HMAC يُعدّ
  أثرًا بشريًا HMAC واحدًا. بهذا F6=1 (موافقة الكتابة وحدها؛
  التسجيلات والربط قبل تدوير المالك مستبدَلة) وF7=0 ولا
  `"HMAC-SHA256"` في التصدير بعد تدوير الإنسانين.
- تحقق: F3 وF4 وF5 وF6 خضراء؛ `d1.py` يخرج 0 (صادق
  `ok: true`، حذف الوثيقة `ok: false` unbacked=5 مسمّاة،
  اختلاق حدث `ok: false` «audit chain broken at sequence
  99999»)؛ `test_round5` أخضر كاملًا (15، E13 خصوصًا:
  وثيقة مزوّرة بـHMAC ومفتاح نواة تفشل مسمّاة)؛
  `tests/test_audit_external.py` (7) أخضر.

## Q7 — ما نُفّذ (X6/X7)

- `kernel/ed25519_verify.py`: نسخة SSHSIG يجب أن تساوي 1
  («SSHSIG version must be 1, got version N») والحقل المحجوز
  فارغ («SSHSIG reserved field must be empty»). مفتاح عام ذو
  رتبة صغيرة (8·A = الهوية) يُرفض عند التسجيل في
  `parse_ssh_public_key` وفي نواة `enroll`/`rotate_to_ed25519`
  («small-order ed25519 public key refused»)، والترميز غير
  القانوني x=0 مع بت إشارة 1 يُرفض («non-canonical …
  x=0 with sign bit 1»)؛ `_decode_point` يرفضه لأي نقطة و
  `verify_ed25519` يرفض مفتاحًا صغير الرتبة. مرساة Ed25519
  كما Q2.3 أعلاه.
- متجهات اختبار في `tests/test_ed25519_verify.py` (Q7):
  نقاط هوية/رتبة 4/رتبة صغيرة، ترميز غير قانوني، SSHSIG
  بنسخة 2 وحقل محجوز غير فارغ مبنيين من توقيع OpenSSH حقيقي.
- تحقق: F10 خضراء (الأربعة مرفوضة مسمّاة السبب) وF5 خضراء.

## Q3 — ما نُفّذ (X3)

- `src/uao/human_signer.py`: واجهة واحدة
  `sign(purpose, payload, signer=..., key_file=...) ->
  envelope` بخلفيتين: `sshsig` عبر
  `ssh-keygen -Y sign -n uao-<purpose>` (لا تُقرأ بايتات
  المفتاح الخاص أبدًا) و`hmac` للمحاكاة/الترحيل المعلن فقط.
  الخلفية من `key_alg` المسجل للمبدأ (يُقرأ من الحالة عند
  تمرير `--state`/`sign_for_state`) لا من نوع ملف المفتاح؛
  نوع الملف يُفحص للمطابقة فقط وعدم التطابق رفض صريح يسمي
  الموقّع والخوارزمية والملف، و`key_bytes` خام لمبدأ
  Ed25519 رفض ضد التخفيض الصامت. التوقيع offline بلا حالة
  (اعتماد خطة/bootstrap/`uao sign` بلا `--state`) يستنتج من
  نوع الملف أو `--key-alg` المعلن وتبقى النواة فحص عدم
  التطابق عند الاستعمال؛ تمرير `--state` يرفض مقدمًا.
- كل منتجي الأظرف البشرية في `cli.py` عبر الطبقة: تسجيل
  هوية وتدويرها وسحب مبدأ، ربط فاعل وسحبه وحل تعارض،
  تسجيل سياق، منحة جذرية، اعتماد خطة، موافقة طلب،
  مصالحة، مراحل inbox، bootstrap، وترحيل
  `migrate_sign_existing` (مدير Ed25519 يوقّع SSHSIG
  و`storage.py` يتحقق ضد المفتاح العام المسجل). الحارس
  النصي فارغ: `rg -n "sign_envelope|hmac.new" src/uao/cli.py`
  ويثبته `tests/test_human_signer.py` (7 اختبارات، منها
  رفضا عدم التطابق في الاتجاهين).
- نقل RPC نفسه صار يوقّع بظرف الإنسان: إنسان Ed25519
  يتكلم SSHSIG بملف SSH، وإطلاق النواة بمفتاح SSH يشتق
  المفتاح العام فقط ويطابقه بالمسجل؛ بايتات HMAC لمبدأ
  Ed25519 رفض صريح. بهذا اكتملت دورة F7 من CLI وحده.
- أمر عام: `uao sign --purpose P --payload payload.json
  --signer ID --key-file ssh-key --out envelope.json`
  (اختياري `--state`/`--key-alg`/`--signer-kind`) يكتب
  ظرفًا واحدًا JSON نطاقه `uao-P` بصلاحيات 0600.
- **STOP معلن وحيد:** `hmac_only_purposes = ["admin_join"]`
  — المؤسس المنضم غير مسجل تعريفًا والمادة المسجلة هي
  مفتاح HMAC نفسه؛ يدوّر إلى Ed25519 بعد الانضمام وأثر
  الانضمام يُستبدل بالتدوير في التحقق الخارجي (قرار عدّ
  Q2 محفوظ: F6=1 وF7=0). مكتوب في `STATUS.md` ويظهر في
  `status.hmac_only_purposes` وملخص الحالة وبوابة gate؛
  غرض HMAC-only لمبدأ Ed25519 رفض صريح لا تخفيض.
- تحقق: F7 خضراء (دورة Ed25519 كاملة من CLI:
  تسجيل/ربط/اعتماد/موافقة/مصالحة بمفاتيح SSH،
  `verify-external --anchor` يعطي `ok: true` و
  `hmac_backed_human_artifacts: 0` و`unbacked: 0` ولا
  `"HMAC-SHA256"` في التصدير).

## Q4 — ما نُفّذ (X3)

- `src/uao/trust_model.py`: `compute_trust_model` من
  البشر الفعّالين وحدهم — كلهم Ed25519:
  `kernel_trusted_for_execution_humans_ed25519` (أخضر)؛
  بعضهم HMAC: `mixed_hmac_humans_present` مع العدد؛
  كلهم HMAC أو لا بشر فعّالين:
  `kernel_fully_trusted_hmac` (لا ادعاء Ed25519 بلا بشر).
  الأخيران أصفر دائمًا.
- حُذف الثابت من `kernel_host.py` و`storage.py` و
  `release.py`؛ الحالة وملخص الحالة وبوابة `ops.gate_report`
  وتقرير release كلها تعرض القيمة المحسوبة و
  `hmac_humans`/`ed25519_humans` واللون. فحص
  `human_key_algs` في gate أصفر عند mixed/all-HMAC وبلا
  إنسان Ed25519 فعّال خارج حالة محاكاة موسومة، وأخضر فقط
  عند كل البشر Ed25519؛ `release-check` كذلك بلونه.
- الحارس النصي فارغ:
  `rg -n 'TRUST_MODEL = |"trust_model": "kernel_' src/uao`.
- تصحيح قبول موثق لا إضعاف: تأكيدا `trust_model` الثابت
  في `test_round3` (إنسانان HMAC) و`test_round5` (مالك
  Ed25519 ومعتمِد HMAC) كانا يثبّتان الادعاء الكاذب X3
  نفسه؛ صارا يثبّتان القيمة المحسوبة
  (`kernel_fully_trusted_hmac` بعدد 2، و
  `mixed_hmac_humans_present` بعدد 1) مع تعليق يشرح.
- تحقق: F8 خضراء (حالة نواة وملخص وgate كلها mixed
  بعدد 1 وفحص أصفر).

## Q6 — ما نُفّذ (X5)

- رسالة نواة `plan_approval_revoke` بحقلي
  `{plan_approval_id, envelope}` (أدوار نقل
  runtime/owner/admin؛ الحامل ليس السلطة). ظرف المالك
  غرضه `plan_approval_revoke` نطاقه
  `uao-plan_approval_revoke` وحمولته بالضبط
  `{plan_approval_id, plan_approval_digest}`؛ موقّع غير
  مالك أو حمولة لا تربط الوثيقة رفض مسمّى، وظرف فارغ/
  غرض خاطئ رفض يسمي الغرض.
- عند السحب: تُغلق كل جلسات الوثيقة وجلسات منح ذريتها
  (سجل MAC محدّث وحدث `actor_session.closed` لكل جلسة)،
  تُبطل منحة الوثيقة وكل ذريتها، تُوسم الوثيقة
  `revoked`، يُحفظ أثر السحب للتحقق الخارجي
  (`plan_approval_revoke` artifact يسند حدث
  `plan_approval.revoked` في جدول Q2 مع فحص ربط
  `plan_approval_id`)، ويُسجّل الحدث بحمولة تسمي الخطة
  والبصمات والمنحة وعدد الجلسات والناقل. السحب الثاني
  بظرف مالك صالح جديد idempotent معلن
  (`already_revoked`) بلا حدث مكرر.
- قائمة سحب محمية بـMAC: جدول إضافي على schema v4
  `plan_approval_revocations` مفتاحه `envelope_digest`
  للوثيقة؛ إعادة تسجيل الوثيقة نفسها مرفوضة برسالة فيها
  `revoked` حتى لو حُذف صف الوثيقة. حالة قديمة تكتسب
  جدولًا فارغًا بلا إسناد صامت. فتح جلسة جديدة بالوثيقة
  المسحوبة أو بمنحتها المبطلَة رفض صريح، و
  `plan_approvals_active` يستبعد المسحوبة مع عدّاد
  `plan_approvals_revoked` في الحالة والملخص.
- عمر الوثيقة: افتراضي 7 أيام وأقصى 31؛ أكثر من 7 بلا
  `--allow-long-approval` رفض في CLI وفي النواة عند
  التسجيل (قياس من `issued_at` الظرف إلى `expires_at`
  الوثيقة بتسامح 5 دقائق)، وأكثر من 31 رفض دائمًا.
  `long_approval: true` داخل الحقول الموقعة فقط عند
  التفعيل (وثائق ما قبل Q6 تحتفظ بصمتها) ويظهر في
  `plan show`، والتحقق الخارجي يعيد بناء الحقول به.
- جدول السلطة: `PENDING_AUTHORITY_MESSAGES` فارغة،
  ووصفتا `mutate` لحقلي الرسالة فعّالتان بهجومين مولّدين
  في `tests/kernel/test_authority_attacks.py` (ظرف معتمِد
  غير مالك؛ معرف وثيقة مجهولة بظرف مالك لوثيقة أخرى —
  كلاهما يرفض والمنحة تبقى فعالة)، فصار
  `authority_fields_unattacked=0` في الحالة والجدول.
- تحقق: F9 خضراء؛ `test_authority_table` +
  `test_authority_attacks` خضراء (88 اختبارًا)؛
  `test_round5` + `test_round4` خضراء (28 اختبارًا).

## تعديل arrange الموثق (الجولة 5، E1–E4)

التعديل الوحيد على قبول جولة سابقة، وهو المسموح في
القاعدة الصارمة 7: في `tests/adversarial/test_round5.py`
صار `Round5Tests.open_session` — خطوة الإعداد في E1–E4 —
يفرّع على `KERNEL_ABI`: على ABI ≤ 11 (أساس `3a059d1`)
يرسل بصمة الربط باسمها القديم `plan_digest`، وعلى
ABI ≥ 12 يرسل `session_binding_digest`. قبل التعديل كان
يرسل الاسم الجديد دائمًا، فكانت E1–E4 تسقط على الأساس
بخطأ إعداد (`unknown field(s) ['session_binding_digest']`)
قبل الوصول إلى الهجوم — وهو «الأحمر لسبب خاطئ» الذي
كشفه التوجيه السادس. لم يُضعَف أي assert في E1–E4،
وE11 ما زال يثبّت أن `plan_digest` حقل مجهول على
ABI ≥ 12. بعد التعديل ملف `test_round5.py` كله أخضر على
HEAD الحالي (15 اختبارًا).

## STOP صريح: أحمر الجولة 5 v2 لم يُعاد توليده

`docs/evidence/round5-red-v2.txt` مكتوب بصراحة: أساس
`3a059d1` غير متاح محليًا (لا تاريخ git في هذه الشجرة،
ونسخة `src` النقية `/tmp/uao-base-src` فُقدت، ولا نسخة
محفوظة في `~/workspace`)، فلم تُعاد E1–E4 ضده ولم
تُخترع نتيجة. الملف يوثّق تعديل arrange أعلاه والأمر
الذي يعيد التوليد عند توفر الأساس
(`scripts/red-proof.sh 3a059d1` بتاريخ محلي، أو مع
`UAO_RED_PROOF_BASE_SRC` لنسخة 0.7.0 نقية)؛ والسكربت
بغياب الأساس يرفض بخروج 2 ويترك الملف دون لمس، وهو ما
تُحقق منه فعليًا في هذه الشريحة.

## Q8 — ما نُفّذ (الحقيقة المعلنة، الشريحة 5)

- **الطفرات 71 ← 90:** طفرات القسم 4 الثماني عشرة كلها في
  `tests/mutations.json`، زائد إدخال إضافي
  `plan-bound-session-offplan-allowed-generated` بنفس تعديل
  X2 وقاتله الهجوم المولّد
  `test_when_execute_arguments`، ليثبت قتلها بالهجوم المولّد
  داخل البوابة لا بـF1 وحده (Q5). قاتلات اختلفت عن عمود
  التوجيه حيث القاتل المسمى لا يفحص الطفرة فعلًا، وسُمّي
  القاتل الحقيقي: `cli-human-hmac-bypass` و
  `signer-backend-from-filetype` باختباري `test_human_signer`
  (الحارس النصي ورفض عدم تطابق الخلفية)،
  `authority-when-unguarded-allowed` باختبار
  `test_q5_when_without_otherwise_fails` التركيبي، و
  `anchor-hmac-silent` باختبار مرساة يؤكد وسم
  `anchor_alg: hmac_local` في `create_anchor` (تقوية تأكيد
  أُضيفت في هذه الشريحة). خط أساس رفوعات الأمن رُفع في
  التغيير نفسه مع الطفرات الحارسة في 5 ملفات تجاوزته
  (`human_signer` 0←3، `kernel/client` 13←18،
  `kernel/principals` 67←69، `kernel_host` 9←12،
  `storage` 84←91) وفق قاعدة release-check.
- **تقويتا تأكيد بلا إضعاف:** F2 تؤكد `plan_bound` في سجل
  المنحة الفرعية بعد تأكيدات الرفض (بدونها تنجو
  `plan-bound-not-inherited` لأن جلسة الأب ترفض وحدها)، وF9
  تؤكد `sessions_closed >= 1` (بدونها تنجو
  `revoke-leaves-sessions` لأن إبطال المنحة يرفض وحده).
  وF12 جديد: يشغّل `red-proof.sh` ضد أساس فارغ في شجرة
  مؤقتة ويؤكد أن `SETUP_ERROR` لا يُحتسب أحمر (قاتل
  `red-proof-counts-setup-error`).
- **ABI 12 ← 13:** رسالة الإرسال الجديدة
  `plan_approval_revoke` و10 ملفات قفل تغيّرت؛ رُفع
  `KERNEL_ABI` وبصمات `kernel.lock` وكُتب مبرر التضييق في
  `docs/KERNEL_CHANGES.md` (قسم ABI 13). فرع arrange في
  `test_round5` على ABI (≤11 `plan_digest`، ≥12
  `session_binding_digest`) يبقى صحيحًا عند 13.
- **حقول معلنة جديدة:** تقرير release يحمل
  `hmac_only_purposes` و`authority_fields_unattacked` (ومعه
  الأسماء) و`plan_approvals_revoked` من ملخص حالة القبول،
  وملخص الحالة نفسه صار يحمل `authority_fields_unattacked`
  كما تحمله حالة النواة. `STATUS.md` المولّد يعرض
  `trust_model` المحسوب و`human_key_algs` وعدد الوثائق
  السارية والمسحوبة وSTOPات معدودة، و
  `scripts/check-status-truth.py` يتحقق منها كلها ضد
  `release.json`.
- **`SECURITY.md`:** الجملة الحرفية من Q8.3 عن التحقق
  الخارجي وآخر مرساة، وتصحيح جملة `trust_model` الثابتة
  القديمة إلى المحسوب مع STOP `admin_join`.
- **الإصدار 0.9.0** في `src/uao/__init__.py` ومدخل
  `CHANGELOG.md` وقسم README.
- **`git diff --stat 2620021 HEAD` غير متاح محليًا:**
  الشجرة بلا commits وتاريخ الأساس على البعيد؛ الأمر يفشل
  بـ`unknown revision`. عدد ملفات اللقطة المحلية يُذكر في
  التقرير مميزًا عن حجم التغيير، ولا يُخترع diff.

## STOPات الجولة 6 المعدودة (اثنان، لا ثالث صامت)

1. `hmac_only_purposes = ["admin_join"]` (Q3): المؤسس المنضم
   غير مسجل تعريفًا؛ يدوّر إلى Ed25519 بعد الانضمام وأثره
   يُستبدل بالتدوير في التحقق الخارجي. يظهر في
   `status.hmac_only_purposes` وملخص الحالة وبوابة gate
   وتقرير release و`STATUS.md` المولّد.
2. أحمر الجولة 5 v2 غير المعاد توليده (Q0): أساس `3a059d1`
   غير متاح محليًا، فبقي `docs/evidence/round5-red-v2.txt`
   توثيقًا صريحًا بعدم إعادة التوليد وأمر إعادته، بلا نتيجة
   مخترعة. أحمر الجولة 6 نفسه كامل:
   `docs/evidence/round6-red.txt` فيه F1–F11 كلها
   `ATTACK_ACCEPTED` بلا `SETUP_ERROR`.
