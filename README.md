# TunnelPlus v2.0 — تانل فوق پیشرفته ایران به خارج با پنل وب و تست هوشمند

**TunnelPlus** یک موتور تانل رمزنگاری‌شده، فوق‌سریع و ضد DPI نوشته‌شده با زبان **Go** با **پنل وب گرافیکی داخلی (فارسی/انگلیسی)** روی هر دو سرور ایران و خارج است که به‌طور اختصاصی برای اتصال **یک سرور ایران (Hub)** به **یک یا چند سرور خارج (Nodes)** طراحی شده است.

---

## ویژگی‌های کلیدی

- **پنل وب دوطرفه داخلی (بدون نیاز به Nginx یا دیتابیس):**
  - روی هر سرور خارج یک پنل وب باز می‌شود و **کد اتصال کوتاه (`TP2-...`)** می‌دهد.
  - کد را در پنل وب سرور ایران پیست می‌کنید ← دکمه **«⚡ تست هوشمند همه پروتکل‌ها»** را می‌زنید ← سرور ایران هر ۴ پروتکل را به‌صورت واقعی تست (پینگ + سرعت Mbps) می‌کند و با **۱ کلیک** هر دو سرور را روی بهترین پروتکل متصل می‌کند!
  - مدیریت گرافیکی چند سرور خارج و پورت فورواردینگ (TCP/UDP/وایرگارد) بدون قطعی و بدون نیاز به خط فرمان!
  - پشتیبانی خودکار از **DoH (`1.1.1.1`)** در نصب‌کننده برای سرورهایی که DNS عادی آن‌ها بسته است.

- **۸ پروتکل قدرتمند و تخصصی (تست هوشمند خودکار همه ۸ مورد در پنل وب + دو حالت مستقیم و معکوس):**
  - `utls-wss` **(⭐ بهترین ضد DPI)**: اثرانگشت دقیق مرورگر **Google Chrome (uTLS JA3/JA4)** + WebSocket + **Smux v2** + **Decoy HTTP**
  - `utls-tls`: اثرانگشت دقیق مرورگر **Chrome (uTLS)** + TLS 1.3 خالص + **Smux v2** + Decoy HTTP
  - `h2-mux`: **HTTP/2 واقعی با استتار gRPC** + Chrome uTLS + **Smux v2** + Decoy HTTP/2
  - `kcp-mux` **(⭐ پادشاه پکت‌لاس و سرعت)**: **KCP روی UDP** + تصحیح خطای **Reed-Solomon FEC (10+3)** + رمزنگاری **AES-256** + Smux v2
  - `quic`: **QUIC / HTTP3** با استریم‌های مستقل روی UDP (بدون افت سرعت TCP-over-TCP)
  - `wss-mux`: WebSocket روی **TLS 1.3** + **Yamux** + Decoy HTTP
  - `tls-mux`: **TLS 1.3** خالص + **Yamux** + Decoy HTTP
  - `tcp-mux`: رمزنگاری **AES-256-GCM** خالص + **Yamux** (سرعت خطی با AES-NI)
  - `GRE (Layer-3 Kernel Tunnel)`: تانل کرنل لینوکس (`ip_gre` / IP Proto 47) با پشتیبانی از ۱ سرور ایران به چند سرور خارج (`10.99.x.1 <-> 10.99.x.2`)، MSS Clamping خودکار، پورت فوروارد کرنل `iptables` و پایداری پس از ریبوت (`tp-gre` / گزینه ۱۳ منوی `tp`)!
  - **پشتیبانی همزمان از Direct Mode (ایران ← خارج) و Reverse Mode (خارج ← ایران):** اگر دیتاسنتر ایران ترافیک ورودی خارج را محدود می‌کند، از **Direct Mode** استفاده کنید تا سرور ایران خودش به ۱ یا چند سرور خارج وصل شود!
- **امنیت در سطح سازمانی:**
  - رمزنگاری اجباری **TLS 1.3** با تولید خودکار گواهی ECDSA P-256
  - **Certificate SHA-256 Pinning** برای جلوگیری کامل از حملات MITM (حتی بدون نیاز به دامنه!)
  - احراز هویت **HMAC-SHA256** با پنجره زمانی ضد Replay Attack
- **اتصال همزمان ۱ یا چند سرور خارج به ۱ سرور ایران (1-to-N Hub):**
  - می‌توانید همزمان چندین سرور خارج (`de-1`, `nl-1`, `fi-1`, `tr-1`, ...) را روی یک پورت واحد به یک سرور ایران متصل کنید.
  - امکان اختصاص پورت‌های مجزا برای هر سرور خارج **یا** استفاده از حالت **Failover / Least-RTT / Round-Robin** روی یک پورت مشترک!
- **پورت فورواردینگ فوق‌العاده انعطاف‌پذیر (TCP و UDP):**
  - تک پورت: `2053`
  - چند پورت همزمان: `80,443,2053,2083,8443`
  - تغییر پورت (Remapping): `8443->443` (پورت `8443` روی ایران به `443` روی خارج)
  - رنج پورت: `20000-20020`
  - پشتیبانی کامل از **TCP**، **UDP** یا **هر دو همزمان (`both`)**
- **حداکثر سرعت و پایداری:**
  - **Connection Pooling** (چندین کانال موازی رمزنگاری‌شده برای هر سرور خارج، پیش‌فرض ۴ کانال)
  - **Zero-Downtime Hot Reload** (اضافه/حذف پورت بدون قطع شدن تانل‌های فعال!)
  - مانیتورینگ زنده پینگ (`RTT ms`)، ترافیک TX/RX و اتصال مجدد خودکار
  - بهینه‌سازی خودکار هسته اوبونتو (**TCP BBR + fq + sysctl**)

---

## نصب تک‌خطی روی سرورهای اوبونتو (Ubuntu 20.04 / 22.04 / 24.04)

روی سرور **ایران** و سرور(های) **خارج** دستور زیر را با دسترسی `root` اجرا کنید:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh)
```

پس از نصب، منوی تعاملی به‌صورت خودکار باز می‌شود (هر زمان خواستید با دستور **`tp`** دوباره منو را باز کنید).

---

## راهنمای سریع راه‌اندازی (۳ مرحله)

### مرحله ۱: تنظیم سرور ایران (Hub)
1. دستور نصب تک‌خطی را روی سرور **ایران** اجرا کنید.
2. از منوی `tp` گزینه **`1) Setup Iran Server (Hub)`** را انتخاب کنید.
3. پروتکل (پیشنهاد: `wss-mux`) و پورت تانل (پیشنهاد: `443`) را انتخاب کنید.
4. در پایان، یک **دستور تک‌خطی آماده (Join Command)** چاپ می‌شود.

### مرحله ۲: اتصال ۱ یا چند سرور خارج (Foreign Nodes)
همان دستور تک‌خطی چاپ‌شده در سرور ایران را روی **هر سرور خارج** اجرا کنید — فقط برای هر سرور خارج مقدار `--id` را متفاوت بگذارید:

```bash
# سرور خارج اول (مثلاً آلمان):
bash <(curl -fsSL https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh) \
  --node --hub IRAN_IP:443 --id de-1 --transport wss-mux --token <TOKEN> --pin <CERT_PIN> --pool 4

# سرور خارج دوم (مثلاً هلند) به همان سرور ایران:
bash <(curl -fsSL https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh) \
  --node --hub IRAN_IP:443 --id nl-1 --transport wss-mux --token <TOKEN> --pin <CERT_PIN> --pool 4
```

### مرحله ۳: تنظیم پورت فورواردینگ روی سرور ایران
در سرور ایران دستور `tp` را بزنید و گزینه **`3) Add / Update Port Forwarding Rule`** را انتخاب کنید (یا مستقیم با CLI):

```bash
# فوروارد چند پورت به سرور آلمان (TCP + UDP):
tunnelplus route add -c /etc/tunnelplus/config.yaml \
  --name germany --nodes de-1 --proto both --ports 2053,2083,8443->443

# فوروارد پورت‌ها و رنج پورت به سرور هلند روی همان سرور ایران:
tunnelplus route add -c /etc/tunnelplus/config.yaml \
  --name netherlands --nodes nl-1 --proto tcp --ports 2087,2096,30000-30005

# پورت با Failover خودکار بین آلمان و هلند (در صورت قطع آلمان، خودکار روی هلند می‌رود):
tunnelplus route add -c /etc/tunnelplus/config.yaml \
  --name ha-edge --nodes de-1,nl-1 --strategy failover --proto both --ports 8080->80
```

مشاهده وضعیت زنده سرورهای خارج، پینگ و پورت‌های فعال:
```bash
tunnelplus status
```

---

## دستورات کاربردی CLI

| دستور | عملکرد |
|---|---|
| `tp` | باز کردن منوی تعاملی مدیریت TunnelPlus |
| `tunnelplus status` | نمایش زنده سرورهای خارج متصل، پینگ (RTT)، تعداد کانال‌ها، ترافیک و پورت‌ها |
| `tunnelplus route list -c /etc/tunnelplus/config.yaml` | لیست تمام قوانین پورت فورواردینگ |
| `tunnelplus reload` | بارگذاری مجدد پورت‌ها بدون قطعی (Zero-Downtime) |
| `journalctl -u tunnelplus -f` | مشاهده لاگ زنده سرویس |

## حذف کامل (Uninstall)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh) --uninstall
```

---

## Architecture Overview (English)

```
Clients (Iran) ──▶ [Iran Hub: Forwarded TCP/UDP Ports]
                         │
        ┌────────────────┼────────────────┐
        ▼ (TLS1.3/WSS/QUIC Mux Pool)      ▼ (TLS1.3/WSS/QUIC Mux Pool)
  [Foreign Node: de-1]              [Foreign Node: nl-1]
        │                                 │
        ▼                                 ▼
  Upstream Services                 Upstream Services
```

- **Language:** Go 1.23 (static zero-dependency Linux `amd64` & `arm64` binaries)
- **Transports:** `wss-mux` (WSS + TLS 1.3 + Yamux + Decoy HTTP), `tls-mux` (TLS 1.3 + Yamux + Decoy HTTP), `quic` (QUIC + TLS 1.3 native streams)
- **License:** MIT
