# vial-mt

MTProto-прокси для Telegram на Go со встроенным серверным L4-десинком (`NFQUEUE` + `SOCK_RAW`). Работает со стандартными клиентами Telegram (Desktop, Android, iOS) по обычным `ee`-ссылкам (FakeTLS), на стороне клиента ничего ставить не нужно.

Писалось с нуля для ситуаций, когда обычные MTProxy/FakeTLS-прокси в РФ отваливаются на рукопожатии или зависают на «соединении» из-за ТСПУ, а гонять весь трафик через VPN ради одного Telegram не хочется.

## Как это работает

1. **На входе (клиент -> сервер):** `vial-mt` выставляет `TCPMSS=88` на `SYN-ACK` для своего порта. Клиентская ОС сама режет исходящий `ClientHello` (включая ~1.8 КБ постквантовые `X25519MLKEM768` из современного Telegram Desktop) на мелкие сегменты. На скачивание трафика с сервера к клиенту это не влияет — отдача идёт на полном MSS клиента.
2. **На выходе (сервер -> клиент):** `NFQUEUE` перехватывает `ServerHello`, сбрасывает оригинал и через `SOCK_RAW` отправляет его в разобранном виде. Поддерживаются 8 стратегий (`S1_SPLIT`, `S2_DISORDER`, `S3_BADSUM_DECOY`, `S4_LOWTTL_DECOY`, `S5_COMBO_STEALTH`, а также серверные техники из `zapret2`: `S6_PAWS_TS_DECOY` со сдвигом TCP Timestamp по RFC 7323, `S7_SEQOVL_DISORDER` с перекрытием `seq` и `S8_BADACK_DECOY` по RFC 5961).
3. **Маскировка и мульти-SNI:** можно задать сразу несколько доменов в `tls_domains` (например, `ubuntu.com` и `dl.google.com`). При старте сервер снимает реальную геометрию TLS 1.3 с каждого домена. Чужие запросы, сканеры и пробы с неверным секретом прозрачно проксируются на настоящий домен.
4. **Умная адаптация (`/24`):** на каждую `/24`-подсеть хранится своя стратегия и минимальная дистанция хопов (`min_estimated_hops` с защитой от ECMP). Ранние клиентские `EOF` и пустые коннекты сканеров игнорируются, есть анти-дребезг (`cooldown` 15 сек) и сохранение профилей на диск (`adaptive_state.json`).
5. **Горячее управление ключами (`SIGHUP`):** добавление и отзыв пользователей через `systemctl reload vial-mt` без перезапуска процесса. У удалённых ключей активные сессии рвутся мгновенно, остальные пользователи продолжают работать без обрыва.
6. **Апстрим:** нативный клиент Telegram MiddleProxy (2048-bit DH, `AES-256-CBC`, `CRC32C`, медиа-DC `-1..-5` и `203`, автообновление `proxy-secret` / `proxy-multi.conf`) с фоллбэком на прямое подключение к DC.

В работе ест ~15–45 МБ RAM и около 0.1% CPU.

## Требования

- Linux VPS за пределами РФ (проверялось на Ubuntu 24.04, ядро 6.8).
- Права `root` (или `CAP_NET_ADMIN` + `CAP_NET_RAW`) для `iptables`, `NFQUEUE` и `SOCK_RAW`.
- `iptables` (правила добавляются при старте и удаляются при остановке; стоит `--queue-bypass` и `FailOpen`, так что при падении процесса сеть не встанет).

## Установка в одну команду

На чистой Ubuntu/Debian VPS от `root`:

```bash
curl -fsSL https://raw.githubusercontent.com/Tawreos228/vial-mt/main/deploy/install.sh | bash
```

Скрипт сам определит архитектуру (`amd64`/`arm64`), внешний IP и сетевой интерфейс, скачает последний релиз, сгенерирует секрет в `/opt/vial-mt/config.json`, настроит UFW + systemd и выведет готовые `tg://proxy?...` ссылки. Если у вас есть свой домен (привязанный A-записью к серверу), можно сразу передать его — ссылки сгенерируются на домен, и при смене IP их не придётся передобавлять в Telegram:

```bash
curl -fsSL https://raw.githubusercontent.com/Tawreos228/vial-mt/main/deploy/install.sh | VIAL_DOMAIN=proxy.example.com bash
```

## Ручная установка

1. Скачайте архив под вашу архитектуру из [Releases](https://github.com/Tawreos228/vial-mt/releases) и распакуйте в `/opt/vial-mt`:

```bash
mkdir -p /opt/vial-mt
tar -xzf vial-mt-v2.0.0-linux-amd64.tar.gz -C /opt/vial-mt
cd /opt/vial-mt
```

2. Создайте конфиг и сгенерируйте секрет:

```bash
cp config.example.json config.json
./vial-mt -gen-secret
```

3. Укажите в `config.json` ваш `public_host`, порт (например `24444`, либо `443` со встроенным `sni_passthrough` — см. ниже), интерфейс (`ip route get 1.1.1.1`) и секрет в `users`.

4. Откройте порт и запустите сервис:

```bash
ufw allow 24444/tcp
cp deploy/vial-mt.service /etc/systemd/system/vial-mt.service
systemctl daemon-reload
systemctl enable --now vial-mt
```

## Работа на порту 443 вместе с обычными сайтами

На мобильных операторах (особенно МегаФон) ТСПУ периодически режет входящие многопакетные `ClientHello` на высоких портах (`24444` и т.п.), при этом стандартный порт `443` не трогает. Ставить `vial-mt` *позади* `nginx stream` нельзя — тогда `nginx` сам отправляет в интернет обычный `ServerHello` без нашего L4-десинка, и ТСПУ его режет.

Вместо этого `vial-mt` умеет сам стоять на `0.0.0.0:443` и одновременно:
- отдавать ваш настоящий сайт (`127.0.0.1:8443`) обычным браузерам и проверкам ТСПУ;
- принимать MTProto-подключения по **вашему же домену в `SNI`** (настоящая маскировка: DNS домена честно указывает на этот IP, а геометрия TLS 1.3 клонируется прямо с вашего `nginx`!).

```json
{
  "listen_addr": "0.0.0.0:443",
  "public_host": "example.com",
  "public_port": 443,
  "tls_domain": "example.com",
  "mask_target": "127.0.0.1:8443",
  "tls_domains": ["example.com", "yandex.ru", "ozon.ru"],
  "sni_passthrough": {
    "www.example.com": "127.0.0.1:8443"
  },
  "desync": {
    "enabled": true,
    "port": 443,
    "selective_desync": true,
    "syn_ack_mss": 0
  }
}
```

При `"selective_desync": true` и `"syn_ack_mss": 0` трафик ваших сайтов вообще не затрагивается `NFQUEUE` и идёт на полной скорости, а L4-десинк включается точечно только для клиентских сокетов, прошедших проверку HMAC MTProto.

## Управление пользователями без рестарта

1. Сгенерируйте новый ключ:
   ```bash
   /opt/vial-mt/vial-mt -gen-secret
   ```
2. Добавьте или удалите строку в блоке `users` в `/opt/vial-mt/config.json`.
3. Примените на лету (активные сессии остальных пользователей не порвутся, а удалённые ключи отключатся сразу):
   ```bash
   systemctl reload vial-mt
   ```
4. Вывести актуальные ссылки для всех пользователей и доменов:
   ```bash
   /opt/vial-mt/vial-mt -print-links -config /opt/vial-mt/config.json
   ```

## Проверка и мониторинг

Локальный JSON-эндпоинт со статистикой по трафику, юзерам, подсетям `/24` и L4-десинку (`127.0.0.1:9445`):

```bash
curl -s http://127.0.0.1:9445/stats | jq
```

Сквозной самотест (поднимает по 6 параллельных `X25519MLKEM768` потоков до DC1/DC2/-DC2/DC4/DC5 для каждого домена из `tls_domains`):

```bash
./vial-mt -config config.json -selftest -target ВАШ_IP:24444
```

Опциональный веб-дашборд (`deploy/dashboard.py`):

```bash
# Впишите свой ключ в Environment=DASH_KEY=... внутри deploy/vial-mt-dash.service
cp deploy/vial-mt-dash.service /etc/systemd/system/vial-mt-dash.service
ufw allow 9446/tcp
systemctl daemon-reload
systemctl enable --now vial-mt-dash
```

## Сборка из исходников

Нужен Go 1.24+:

```bash
git clone https://github.com/Tawreos228/vial-mt.git
cd vial-mt
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o vial-mt ./cmd/vial-mt
```

## Лицензия

MIT — см. [LICENSE](LICENSE).
