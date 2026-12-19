# نشر عملية النواة (T7 — حراسة المفاتيح وحدود نظام التشغيل)

الحد الحقيقي هو مستخدم نظام التشغيل: عملية تعمل بالمستخدم نفسه
تقرأ ملفات المستخدم نفسه. لذلك تُنشر النواة بمستخدم نظام تشغيل
مستقل يملك وحده مفتاح النواة وقاعدة الحالة، والأغلفة (الخدمة،
العامل، العنقود، CLI) تتكلم معها عبر مقبس Unix بمبادئ مسجلة
لكلٍّ منها.

## التخطيط

```
/var/lib/uao/state/state.db          # مجلد الحالة (0700، مالكه uao-kernel)
/etc/uao/kernel.key                  # مفتاح النواة (0600، مالكه uao-kernel)
                                     # خارج مجلد الحالة إلزاميًا
/run/uao/kernel.sock                 # مقبس النواة (0660، مجموعة uao-wrappers)
```

- على الملف غير المحاكى (`universal-service` و`bare`) ترفض
  النواة البدء إذا كان مفتاح النواة داخل مجلد الحالة، والقيمة
  الافتراضية `<state>.kernel.key` مرفوضة (A13). المسار يُعطى
  صراحة: `--kernel-key-file` أو متغير البيئة
  `UAO_KERNEL_KEY_FILE`.
- `uao init` يرفض التهيئة بلا مسار مفتاح نواة خارج مجلد الحالة.
- حالة قديمة مفتاحها بجوار الحالة: انقل ملف المفتاح نفسه (لا
  تولّد مفتاحًا جديدًا؛ الصفوف الموقعة بـMAC لا تُقرأ بغيره) إلى
  خارج مجلد الحالة، وغيّر مالكه إلى مستخدم النواة 0600، ثم
  مرّر المسار الجديد.

## التشغيل بمستخدم مستقل

```sh
# مرة واحدة: تهيئة بمالك بشري ومفتاح خارج مجلد الحالة
sudo -u uao-kernel uao init \
  --state /var/lib/uao/state/state.db \
  --admin vooo --controller person-vooo \
  --key-file /home/vooo/vooo.key \
  --kernel-key-file /etc/uao/kernel.key

# النواة وحدها، بمستخدمها، ومقبس لمجموعة الأغلفة
sudo -u uao-kernel uao serve-kernel \
  --state /var/lib/uao/state/state.db \
  --profile universal-service \
  --run-as uao-kernel \
  --kernel-key-file /etc/uao/kernel.key \
  --socket /run/uao/kernel.sock \
  --socket-group uao-wrappers \
  --principal runtime:service \
  --principal-key /etc/uao/runtime-service.key
```

- `--run-as <os-user>`: تتحقق عملية النواة من `euid` الخاص بها
  وترفض البدء بغير ذلك المستخدم. تحت systemd يقابل ذلك
  `User=uao-kernel` في الوحدة، مع `serve-kernel --run-as
  uao-kernel` تأكيدًا داخل العملية نفسها.
- `--socket-group <group>`: المقبس 0660 لتلك المجموعة؛ بلا
  مجموعة المقبس 0600 لمالك النواة وحده.
- مفتاح الغلاف (`--principal-key`) ملف 0600 يملكه مستخدم
  الغلاف، والمبدأ نفسه مسجل مسبقًا بظرف مدير
  (`uao principal enroll --id runtime:service --kind system
  --roles runtime ...`). لا تسجيل تلقائي ولا إنشاء مفتاح
  تلقائي على ملف غير محاكى.

## SO_PEERCRED: طبقة ثانية فوق HMAC

عند تسجيل مبدأ يمكن ربطه بمستخدم نظام تشغيل:

```sh
uao principal enroll --state /var/lib/uao/state/state.db \
  --id runtime:service --kind system --controller wrapper \
  --key-file /etc/uao/runtime-service.key --roles runtime \
  --os-uid "$(id -u uao-service)" \
  --by vooo --by-key /home/vooo/vooo.key
```

`os_uid` مربوط بظرف التسجيل نفسه ومحفوظ في سجل المبدأ الموقّع
بـMAC. على Linux تقارن النواة uid عملية الطرف من `SO_PEERCRED`
على مقبس Unix بالمبدأ الموقّع؛ الاختلاف رفض
(`peercred uid mismatch`). حيث لا يتوفر `SO_PEERCRED` تعلن
`status` ذلك (`peercred: "unavailable"`)، والمبدأ ذو `os_uid`
مسجل يُرفض بدل التظاهر بفحصه. مبدأ بلا `os_uid` مسجل يتكلم
بظرف HMAC وحده، وحالة peercred معلنة في `status` دائمًا.

## توقيع الإنسان ومفتاح المالك (الجولة الخامسة)

الإنسان يوقّع خارج الآلة بـ`ssh-keygen -Y sign -n uao-<purpose>`،
والنواة تحفظ مفتاحه العام وحده؛ `status.trust_model` يساوي
`kernel_trusted_for_execution_humans_ed25519`. النواة ما تزال
موثوقة للتنفيذ: نواة مخترقة تستطيع التنفيذ، والتحقق الخارجي
(`uao audit verify-external`) يكشفها لاحقًا ولا يمنعها. البشر
القدامى على HMAC يبقون حتى `uao identity rotate` ويظهرون في
`status.human_key_algs` وبند release-check أصفر.

الخدمة والعامل يعملان افتراضيًا بوثائق اعتماد خطط موقعة مسبقًا
(`--plan-approval-file`) بلا مفتاح مالك. تفويض مفتاح المالك
لعملية آلية علني فقط بـ`--owner-key-delegation`، وإلا فشل البدء
مسمّيًا W1؛ عندها `status.owner_key_in_process: true` وبند
أصفر وتدقيق `issued_via: delegated_owner_key`.

## ما لا يثبته هذا

- لا KMS/HSM/IdP مؤسسي ولا مفتاح عتادي، ولا إنتاج موزع.
- من يملك root على المضيف يملك النواة ومفتاحها؛ العزل هنا ضد
  عمليات المستخدمين الآخرين والأغلفة، لا ضد مالك الجهاز.
- الاكتمال محلي على مضيف واحد ضمن النطاق المختبر فقط.

## مفاتيح الأغلفة ودرجات الاستقلال (U5/U4)

- تسجيل غلاف `runtime:*` أو `cli:*` على ملف غير محاكى يتطلب
  `--os-uid` لمستخدم الغلاف، أو `--no-peercred` معلَنًا مربوطًا
  بظرف التسجيل يظهر في `status.wrappers_without_peercred`
  ويجعل بند gate أصفر. بلا أحدهما يُرفض التسجيل؛ طبقة
  `SO_PEERCRED` لا تسقط بصمت.
- ملف مفتاح الغلاف خارج مجلد الحالة إلزاميًا: المسار من
  `UAO_WRAPPER_KEY_DIR` أو خيار صريح (`--principal-key`)،
  وافتراضيًا مجلد `wrapper-keys` بجوار مجلد الحالة لا داخله.
  البدء بمفتاح غلاف داخل مجلد الحالة مرفوض قبل إنشاء أي
  عملية نواة.
- درجات `approval_independence`: ‏`simulated` أو
  `single_operator` أو `quorum_declared` أو
  `quorum_os_separated`. مؤسسان في أمر `init` واحد
  (`--founding-admin`) يعطيان `quorum_declared` حتمًا مع
  التحذير «النِصاب مُعلَن من طقس واحد؛ الاستقلال غير مُثبت».

### إعادة إنتاج `quorum_os_separated` يدويًا (مستخدم ثانٍ حقيقي)

لا يُختبر هذا المسار بتزييف uid. بمستخدمي نظام حقيقيين
`founder1` و`founder2`، والنواة خادمة بمستخدمها ومقبسها
متاح لمجموعة تضم `founder2` أثناء نافذة التأسيس:

```sh
# المؤسس الأول بنفسه؛ --os-uid يساوي uid عملية init نفسها
# فيُسجَّل مثبتًا (init_process)، لا مجرد ادعاء.
sudo -u founder1 uao init \
  --state /var/lib/uao/state/state.db \
  --admin founder-1 --controller person-founder-1 \
  --key-file /home/founder1/founder1.key \
  --kernel-key-file /etc/uao/kernel.key \
  --os-uid "$(id -u founder1)"

# المؤسس الثاني بنفسه، بمفتاح ولّده، بلا --by؛ النواة
# تسجّل os_uid من SO_PEERCRED على المقبس.
sudo -u founder2 uao admin join \
  --state /var/lib/uao/state/state.db \
  --id founder-2 --controller person-founder-2 \
  --key-file /home/founder2/founder2.key \
  --kernel-key-file /etc/uao/kernel.key
# المتوقع: os_uid يساوي id -u founder2 و
# approval_independence: quorum_os_separated وsod_warning_ar: null

uao gate-report --state /var/lib/uao/state/state.db
# المتوقع: sod_independence pass بتفصيل quorum_os_separated
```

الانضمام مفتوح فقط حتى يكتمل النِصاب المؤسس؛ من يصل إلى
مقبس النواة أثناء نافذة التأسيس يستطيع الانضمام، فالتحكم
بأذونات المقبس أثناء النافذة جزء من الطقس. الانضمام من uid
المؤسس الأول نفسه يبقى `quorum_declared` مع التحذير.
