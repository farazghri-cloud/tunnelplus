# TunnelPlus v3.0 — تانل فوق‌پیشرفته ایران به خارج (۲۲ پروتکل: کرنل GRE/IPIP/FOU/GUE + ۱۸ پروتکل ضد-DPI + پنل وب)

**TunnelPlus** یک موتور تانل فوق‌سریع، رمزنگاری‌شده و ضد-DPI نوشته‌شده با **Go** (تک فایل بدون وابستگی) با **پنل وب گرافیکی دوطرفه (فارسی/انگلیسی)** روی هر دو سرور ایران و خارج است که هم از **۴ تانل مستقیم کرنل لینوکس (`GRE Direct`, `IPIP`, `FOU-GRE`, `GUE-IPIP`)** و هم از **۱۸ پروتکل ضد-DPI** با **تست زنده سریع (~۷ ثانیه)** و **Auto-Pool هوشمند** پشتیبانی می‌کند.

---

## نصب تک‌خطی روی سرورهای اوبونتو (Ubuntu 20.04 / 22.04 / 24.04)

> تمام دستورات زیر به‌صورت خودکار از **DoH (`1.1.1.1`)** پشتیبانی می‌کنند و حتی روی سرورهای ایران که DNS عادی (UDP 53) آن‌ها بسته است بدون خطا اجرا می‌شوند. با دسترسی `root` اجرا کنید:

### ۱. نصب روی سرور ایران (Hub + پنل وب + بهینه‌سازی BBR)
```bash
bash <(curl -4 -fsSL --doh-url https://1.1.1.1/dns-query https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh) --iran
```

### ۲. نصب روی سرور خارج (Node + پنل وب + کد اتصال `TP2-...`)
```bash
bash <(curl -4 -fsSL --doh-url https://1.1.1.1/dns-query https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh) --foreign
```
*(پورت آزاد `443` یا `8443` و فایروال به‌صورت خودکار تنظیم شده و آدرس پنل + رمز ورود چاپ می‌شود.)*

### ۳. آپدیت به آخرین نسخه (بدون پاک شدن تنظیمات — روی ایران یا خارج)
```bash
curl -4 -fsSL --retry 3 --doh-url https://1.1.1.1/dns-query https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh -o /tmp/tp-install.sh && bash /tmp/tp-install.sh --no-menu && systemctl restart tunnelplus
```

### ۴. نصب با منوی تعاملی (حالت دستی / پیشرفته / GRE)
```bash
bash <(curl -4 -fsSL --doh-url https://1.1.1.1/dns-query https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh)
```

---

## راه‌اندازی تانل از طریق پنل وب (۳ قدم ساده)

1. **در پنل وب سرور خارج** (`http://FOREIGN_IP:2099`):
   - روی دکمه **«📋 کپی کد اتصال»** (`TP2-...`) کلیک کنید.
2. **در پنل وب سرور ایران** (`http://IRAN_IP:2099`):
   - کد اتصال را پیست کنید و روی **«⚡ تست هوشمند همه پروتکل‌ها (Auto-Test)»** بزنید.
   - سرور ایران هر **۱۸ پروتکل** را به‌صورت واقعی تست (پینگ + سرعت ۴کاناله) می‌کند و بهترین پروتکل را مشخص می‌کند؛ با **۱ کلیک** هر دو سرور به هم متصل می‌شوند.
   - حالت **`🤖 Auto-Pool`** به‌صورت پیش‌فرض فعال است و بر اساس تعداد کاربران زنده و قدرت CPU سرور، تعداد کانال‌ها را بدون قطعی تنظیم می‌کند.
3. **تنظیم پورت فورواردینگ (بدون قطعی):**
   - در بخش «مدیریت پورت فورواردینگ» نام دلخواه، سرور(های) خارج مقصد، پروتکل (`TCP + UDP` یا `UDP` برای وایرگارد) و پورت‌ها را وارد و ذخیره کنید:
     - تک پورت: `42144`
     - چند پورت همزمان: `2053,2083,8443`
     - تغییر پورت (Remap): `8443->443`
     - رنج پورت: `20000-20020`
     - وایرگارد آماده: دکمه **`🛡️ پیش‌فرض وایرگارد (51820 UDP)`**

---

## اتصال همزمان دو سرور ایران به یک سرور خارج (مثلاً V2Ray + وایرگارد)

اگر روی یک سرور خارج همزمان V2Ray و WireGuard دارید و می‌خواهید به **دو سرور ایران جداگانه** وصل شوند بدون اینکه تست یا تغییر پروتکل یکی، دیگری را قطع کند:

1. در پنل سرور خارج (`http://FOREIGN_IP:2099`) به بخش **«🔌 پورت‌های تانل جداگانه»** بروید.
2. یک پورت جداگانه (مثلاً **`2083`** با نام `wg-1`) بسازید و در فایروال سرور خارج باز کنید:
   ```bash
   ufw allow 2083/tcp 2>/dev/null; ufw allow 2083/udp 2>/dev/null
   ```
3. **کد اتصال مستقلِ همان پورت `2083`** را کپی و در پنل سرور ایران دوم پیست کنید.
   - پورت اصلی (`8443` / `443`) برای سرور ایران اول و پورت جدید (`2083`) برای سرور ایران دوم **کاملاً مستقل و بدون تداخل** عمل می‌کنند!

---

## لیست کامل ۲۲ پروتکل (۴ تانل کرنل + ۱۸ پروتکل ضد-DPI)

### 🚀 تانل‌های مستقیم کرنل لینوکس در پنل وب (۰٪ CPU، پینگ خام، راه‌اندازی ۱-کلیکی هر دو سرور)
| روش کرنل | پروتکل شبکه | بهترین کاربرد |
|---|---|---|
| `gre` | **GRE Direct** (IP Proto 47 + کلید ۳۲بیتی + `ignore-df` + MSS Clamping) | **پادشاه وایرگارد (`51820 UDP`) و V2Ray** — صفر CPU، صفر رم، پینگ خام |
| `ipip` | **IPIP Direct** (IP Proto 4 — کمترین سربار ۲۰ بایت) | مسیرهایی که Proto 47 بسته ولی Proto 4 باز است |
| `fou-gre` | **FOU-GRE** (GRE داخل UDP کرنل) | عبور از فایروال و NATهایی که GRE خام را می‌بندند |
| `gue-ipip` | **GUE-IPIP** (IPIP داخل UDP کرنل) | عبور از فایروال و NATهایی که IPIP خام را می‌بندند |

### 🥷 پروتکل‌های مخفی ضد-DPI شدید (Stealth)
| پروتکل | ویژگی کلیدی | بهترین کاربرد |
|---|---|---|
| `tcp-stealth` | رمزنگاری ۲ بایت طول فریم + هندشیک فرگمنت‌شده + پدینگ تصادفی + AES-256-GCM | دیتاسنترهایی با DPI بسیار شدید و فیلترینگ آماری |
| `tls-frag` | Chrome uTLS 1.3 با فرگمنت ClientHello (`20..44B`) | دور زدن فیلتر SNI و تایم‌اوت هندشیک TLS |
| `faketls` | شبیه‌ساز رکورد TLS 1.3 (`17 03 03`) یک‌مرحله‌ای بدون سرتیفیکیت واقعی | عبور در شرایطی که هم TLS خودامضا و هم TCP خام مسدود است |

### 🛡️ پروتکل‌های اختصاصی وایرگارد و ضد-فیلتر TLS
| پروتکل | ویژگی کلیدی | بهترین کاربرد |
|---|---|---|
| `udp-obfs` | ارسال مستقیم Stateless UDP با مبهم‌سازی سخت‌افزاری AES-CTR (فقط UDP) | **بهترین پروتکل برای وایرگارد (`51820 UDP`)** بدون افت سرعت TCP-over-TCP |
| `kcp-fast` | توربو UDP KCP با تیک `5ms` و پنجره `4096` (بدون سربار FEC) | وایرگارد و TCP روی لینک‌های دارای پکت‌لاس متوسط |
| `ws-direct` | ۱به۱ HTTP/1.1 WebSocket + AES-256-GCM بدون هندشیک TLS | سرورهای ایرانی که هندشیک TLS روی آن‌ها مسدود/کند است |

### ⚡ پروتکل‌های ۱به۱ فوق‌سریع بدون صف (Zero-HoL Pre-Warmed)
| پروتکل | ویژگی کلیدی | بهترین کاربرد |
|---|---|---|
| `utls-wss-direct` | ۱به۱ Chrome uTLS 1.3 + WebSocket + Decoy (بدون صف Smux) | بهترین ترکیب ضد-DPI + سرعت بالا برای سرورهای پرترافیک |
| `utls-direct` | ۱به۱ Chrome uTLS 1.3 خالص + Decoy (بدون سربار ماسک WS) | پینگ پایین، مصرف CPU کمتر و سرعت عالی برای هزاران کاربر همزمان |
| `raw-direct` | احراز هویت HMAC + **`splice(2)` کرنل لینوکس (Zero-Copy)** | حداکثر سرعت ممکن و پینگ خام (مناسب ترافیک رمزنگاری‌شده VLESS/Reality/Trojan) |
| `tcp-direct` | ۱به۱ AES-256-GCM خالص بدون TLS و بدون صف | سرعت خطی AES-NI بدون اثرانگشت TLS/SNI |

### 🔀 پروتکل‌های مالتی‌پلکس، UDP و Layer-3
- `utls-wss` / `utls-tls` / `h2-mux` (Chrome uTLS + Smux v2 + Decoy)
- `kcp-mux` (UDP KCP + Reed-Solomon FEC 10+3 + AES-256 — ضد پکت‌لاس شدید)
- `quic` (UDP QUIC / HTTP3 با 0-RTT و پنجره `64 MiB`)
- `wss-mux` / `tls-mux` / `tcp-mux` (مالتی‌پلکس Yamux)
- **`GRE` (Layer-3 Kernel Tunnel):** مدیریت کامل تانل کرنل لینوکس با دستور `tp-gre` یا گزینه ۱۳ در منوی `tp`

---

## دستورات کاربردی و مدیریت سریع

### بازیابی یا تغییر رمز عبور پنل وب (بدون پاک شدن تنظیمات)
```bash
# تنظیم رمز دلخواه:
tunnelplus panel enable --pass 'YourNewPass123' && systemctl restart tunnelplus

# یا ساخت خودکار رمز تصادفی امن:
tunnelplus panel enable && systemctl restart tunnelplus
```

### سایر دستورات پرکاربرد
| دستور | عملکرد |
|---|---|
| `tunnelplus status` | مشاهده زنده سرورهای خارج، پینگ (RTT)، حالت Auto-Pool، استریم‌ها و پورت‌ها |
| `tunnelplus panel code` | چاپ مجدد کد اتصال (`TP2-...`) روی سرور خارج |
| `journalctl -u tunnelplus -f` | مشاهده لاگ زنده سرویس |
| `systemctl restart tunnelplus` | ری‌استارت سرویس |
| `tp` | باز کردن منوی تعاملی پیشرفته |
| `tp-gre` | مدیریت تانل کرنل GRE (لایه ۳) |
| `tunnelplus version` | نمایش نسخه نصب‌شده |

### حذف کامل (Uninstall)
```bash
bash <(curl -4 -fsSL --doh-url https://1.1.1.1/dns-query https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh) --uninstall
```

---

## Architecture & Technical Highlights (English)

```
Clients (Iran) ──▶ [Iran Hub: TCP/UDP Port Forwarders + Auto-Pool Scaler]
                         │
        ┌────────────────┼────────────────┐
        ▼ (18 Transports: Zero-HoL 1-to-1 / Stealth / UDP-Obfs / Mux)
  [Foreign Node 1]                  [Foreign Node N (Multi-Port Isolated)]
        │                                 │
        ▼                                 ▼
  Upstream Services (Xray / V2Ray / WireGuard / Game / TCP / UDP)
```

- **Engine:** Go 1.23 static zero-dependency Linux `amd64` & `arm64` binaries
- **Performance:** 0-RTT Fast Stream Open, Linux `splice(2)` zero-copy forwarding, Adaptive Auto-Pool with zero-downtime graceful draining, automatic `GOMEMLIMIT` (50% of system RAM), Linux TCP BBR auto-tuning + `tcp_notsent_lowat` & `tcp_mtu_probing=2`
- **Security:** TLS 1.3 + SHA-256 Certificate Pinning, HMAC-SHA256 anti-replay handshakes, active-probe Nginx HTTP decoy, per-port isolated multi-Iran endpoints
- **License:** MIT
