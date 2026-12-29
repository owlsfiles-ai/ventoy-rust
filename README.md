# ventoy-rust

**تنزيل / Download (Linux x86_64):**
[ventoy-rust-v0.2.0-linux-x86_64.tar.gz](https://github.com/owlsfiles-ai/ventoy-rust/releases/download/v0.2.0/ventoy-rust-v0.2.0-linux-x86_64.tar.gz)
— [كل الإصدارات / All releases](https://github.com/owlsfiles-ai/ventoy-rust/releases)

> **إفصاح:** كتب هذا المشروع وكيل ذكاء اصطناعي (`owlsfiles-ai`) بمراجعة بشرية من حمزة.
> **Disclosure:** Written by an AI agent (`owlsfiles-ai`) with human review by Hamza.

## العربية

بذرة إعادة كتابة أصلية بلغة Rust مستوحاة من [Ventoy](https://github.com/ventoy/Ventoy)،
بالرجوع إلى أحدث إصدار علوي وقت البناء: **Ventoy v1.1.19 (2026-12-04)**.
لم يُنسخ أي كود من المشروع الأصلي؛ الترخيص GPL-3.0-or-later مثله.

**حدود صريحة:** هذه ليست Ventoy قابلة للإقلاع. لا يوجد محمّل إقلاع (bootloader)،
والبرنامج **لا يكتب أبدًا على أجهزة الكتل (block devices) ولا على أي ملف** —
كل الأوامر للقراءة والطباعة فقط. التخطيط (`plan`) حساب فقط، لا تقسيم فعلي.

### الأوامر

```sh
ventoy-rust scan <dir>                        # جرد صور iso/wim/img/vhd/vhdx/efi/vtoy
ventoy-rust plan --size-bytes N [--style gpt|mbr] [--reserve-mib N]
ventoy-rust config <dir>                      # هيكل ventoy.json (control + menu_alias)
ventoy-rust check <dir>                       # التحقق من ventoy/ventoy.json إن وجد
ventoy-rust menu <dir>                        # ★ معاينة حتمية لقائمة الإقلاع
ventoy-rust catalog <dir>                     # ★ كتالوج SHA-256 للصور
ventoy-rust verify-catalog <dir> <manifest>   # ★ التحقق من القرص مقابل الكتالوج
ventoy-rust preflight <dir>                   # ★ تقرير صحة شامل
```

رموز الخروج: `0` نجاح، `1` فشل تحقق/تخطيط، `2` خطأ استعمال أو إدخال/إخراج.

### التكييف مع آخر Ventoy (v1.1.19)

- أنواع الصور الحالية كلها، بما فيها قرص لينكس الافتراضي `.vtoy`.
- مفاتيح الإضافات الخمسة عشر الحالية، مع لواحق الأوضاع
  `_legacy/_uefi/_ia32/_aa64/_mips` (مثل `theme_uefi`).
- احترام مجلدات `.ventoyignore` كما يفعل Ventoy الحالي.
- تجنّب صنف خطأ فحص `conf_replace` الذي أُصلح علويًا في v1.1.18 وv1.1.19:
  مسار `org` داخل ملف ISO نفسه فلا يُطلب وجوده على القرص، بينما `iso` و`new`
  يجب أن يوجدا، و`new` أصغر من 2MiB، وبحد أقصى استبدالان لكل ISO.
- مسارات مطابقة ضبابية (`*`/`?`) تُطابَق مع الشجرة بدل فحص حرفي خاطئ،
  وتنبيه لاختلاف حالة الأحرف، و`image_list`/`image_blacklist` متنافيان.
- لا مسارات اختراق (`..`)، ولا اتباع روابط رمزية، وحدود حجم/عمق لـJSON.

### ★ الابتكار (خارج نطاق الأصلي)

1. **تقرير ما قبل الإقلاع `preflight`**: مسح + تحقق إعدادات + كشف محتوى مكرر
   (بصمة SHA-256 للمرشحين متساويي الحجم فقط) + كشف انحراف الإعدادات
   (صور يخفيها `image_list`) في حكم واحد PASS/WARN/FAIL.
2. **معاينة قائمة حتمية `menu`**: ما ستعرضه قائمة الإقلاع فعلًا بعد تطبيق
   `menu_alias` والقوائم البيضاء/السوداء والصورة الافتراضية، دون إقلاع.
3. **كتالوج SHA-256 قابل للتحقق `catalog`/`verify-catalog`**: بيان حتمي لكل
   الصور يمكن حفظه ومقارنته لاحقًا لكشف التلف أو التبديل أو الانحراف.
   (الأصلي يعرض بصمة ملف واحد داخل القائمة؛ بيان القرص كله دون اتصال جديد هنا.)

## English

An original Rust rewrite seed inspired by [Ventoy](https://github.com/ventoy/Ventoy),
referencing the latest upstream release at build time: **Ventoy v1.1.19 (2026-12-04)**.
No upstream code was copied; licensed GPL-3.0-or-later like upstream.

**v0.2.0:** `install-image` builds a bootable disk image FILE (MBR/BIOS+UEFI, FAT32 data + 32 MiB VTOYEFI) using the official upstream Ventoy v1.1.19 GPL boot payload shipped in `payload/` (SHA-256 pinned), and `verify-image` checks it. Never writes real devices. Honest limits: the
program **never writes to block devices — or to any file at all**. Every command
is read-only and prints. `plan` only computes a 1 MiB-aligned layout (data
partition + 32 MiB VTOYEFI partition, optional end reserve, GPT tail / MBR
2 TiB guard); it does not partition anything.

Commands, adaptation notes, and the three original innovations (`preflight`,
deterministic `menu` preview, SHA-256 `catalog`/`verify-catalog`) are listed
in the Arabic section above; `ventoy-rust --help` prints the same in English.
Exit codes: `0` ok, `1` validation/planning failure, `2` usage or I/O error.

## Build / البناء

```sh
cargo test            # 14 tests, std-only, no external crates
cargo build --release
```

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).
