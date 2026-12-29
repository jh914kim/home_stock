import base64
import datetime
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
ENV_FILE = BASE_DIR / ".env"
RIA_FILE = BASE_DIR / "ria_holdings.json"
CAPITAL_FILE = BASE_DIR / "capital_ledger.json"
DIVIDEND_FILE = BASE_DIR / "dividend_config.json"
DIVIDEND_CACHE_FILE = BASE_DIR / "dividend_cache.json"

TOSS_BASE_URL = "https://openapi.tossinvest.com"

SENSITIVE_ENV_KEYS = {
    "TOSS_CLIENT_ID",
    "TOSS_CLIENT_SECRET",
    "KIS_1_CANO",
    "KIS_1_APP_KEY",
    "KIS_1_APP_SECRET",
    "KIS_2_CANO",
    "KIS_2_APP_KEY",
    "KIS_2_APP_SECRET",
    "KIS_3_CANO",
    "KIS_3_APP_KEY",
    "KIS_3_APP_SECRET",
    "KIS_4_CANO",
    "KIS_4_APP_KEY",
    "KIS_4_APP_SECRET",
}

_CRYPTO_LOCK = threading.RLock()
_UNLOCKED_MASTER_PW = None
_DECRYPTED_ENV_CACHE = {}
_AUTH_CACHE_KEY = secrets.token_bytes(32)
_AUTH_VERIFIED_TOKENS = {}  # env_mtime -> set of hmac digests
_POST_UNLOCK_WARMUP_DONE = False
_DASHBOARD_CACHE_LOCK = threading.Lock()
_DASHBOARD_CACHE = {}  # (scope, use_nxt) -> (ts, data)
_HISTORY_CACHE = {}  # (scope, pages) -> (ts, data)
DASHBOARD_CACHE_TTL_SEC = 25.0
HISTORY_CACHE_TTL_SEC = 300.0
PBKDF2_ITERATIONS = 200_000


def _atomic_write_text(path: Path, content: str):
    tmp_path = path.parent / f".{path.name}.{threading.get_ident()}.tmp"
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def invalidate_dashboard_cache():
    with _DASHBOARD_CACHE_LOCK:
        _DASHBOARD_CACHE.clear()
        _HISTORY_CACHE.clear()


def _trigger_post_unlock_warmup():
    global _POST_UNLOCK_WARMUP_DONE
    if _POST_UNLOCK_WARMUP_DONE:
        return
    _POST_UNLOCK_WARMUP_DONE = True

    def _warmup():
        try:
            toss_client.ensure_universe_loaded()
        except Exception:
            pass
        try:
            kis_client.auto_renew_tokens_if_needed(lead_time_seconds=7200)
        except Exception:
            pass

    threading.Thread(target=_warmup, daemon=True, name="PostUnlockWarmup").start()


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def hash_password(password: str, salt: bytes = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    return f"PBKDF2${PBKDF2_ITERATIONS}${_b64e(salt)}${_b64e(dk)}"


def verify_password_hash(password: str, stored_hash: str) -> bool:
    try:
        if not stored_hash or not stored_hash.startswith("PBKDF2$"):
            return False
        _, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        iters = int(iter_str)
        salt = _b64d(salt_b64)
        expected_dk = _b64d(dk_b64)
        actual_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=len(expected_dk))
        return hmac.compare_digest(actual_dk, expected_dk)
    except Exception:
        return False


def _keystream_xor(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    block_idx = 0
    offset = 0
    while offset < len(data):
        counter_bytes = block_idx.to_bytes(8, "big")
        ks_block = hmac.new(enc_key, nonce + counter_bytes, hashlib.sha256).digest()
        chunk_len = min(32, len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ ks_block[i]
        offset += chunk_len
        block_idx += 1
    return bytes(out)


def encrypt_secret(plaintext: str, password: str) -> str:
    if plaintext is None or plaintext == "" or plaintext.startswith("ENC$v1$"):
        return plaintext
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    key_mat = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=64)
    enc_key, mac_key = key_mat[:32], key_mat[32:]
    pt_bytes = plaintext.encode("utf-8")
    ct_bytes = _keystream_xor(pt_bytes, enc_key, nonce)
    mac = hmac.new(mac_key, salt + nonce + ct_bytes, hashlib.sha256).digest()
    return f"ENC$v1${_b64e(salt)}${_b64e(nonce)}${_b64e(ct_bytes)}${_b64e(mac)}"


def decrypt_secret(token: str, password: str) -> str:
    if not token or not token.startswith("ENC$v1$"):
        return token
    parts = token.split("$")
    if len(parts) != 6:
        raise ValueError("잘못된 암호문 형식입니다.")
    _, _, salt_b64, nonce_b64, ct_b64, mac_b64 = parts
    salt = _b64d(salt_b64)
    nonce = _b64d(nonce_b64)
    ct_bytes = _b64d(ct_b64)
    expected_mac = _b64d(mac_b64)
    key_mat = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=64)
    enc_key, mac_key = key_mat[:32], key_mat[32:]
    actual_mac = hmac.new(mac_key, salt + nonce + ct_bytes, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_mac, expected_mac):
        raise ValueError("마스터 비밀번호가 일치하지 않거나 암호문이 손상되었습니다.")
    pt_bytes = _keystream_xor(ct_bytes, enc_key, nonce)
    return pt_bytes.decode("utf-8")


def _read_raw_env_lines():
    if not ENV_FILE.exists():
        return [], {}
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    raw_map = {}
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        raw_map[k.strip()] = v.strip()
    return lines, raw_map


def encrypt_env_file_with_password(password: str, old_password: str = None):
    with _CRYPTO_LOCK:
        lines, raw_map = _read_raw_env_lines()
        if not lines and not raw_map:
            return
        new_lines = []
        handled_keys = set()
        pw_hash = hash_password(password)
        user_plain = raw_map.get("DASHBOARD_USER", "")
        if user_plain.startswith("ENC$v1$") and (old_password or password):
            try:
                user_plain = decrypt_secret(user_plain, old_password or password)
            except Exception:
                pass

        for line in lines:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                new_lines.append(line)
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k in ("DASHBOARD_PASSWORD", "OLD_PASSWORD"):
                handled_keys.add(k)
                continue
            if k == "DASHBOARD_PASSWORD_HASH":
                new_lines.append(f"DASHBOARD_PASSWORD_HASH={pw_hash}")
                handled_keys.add("DASHBOARD_PASSWORD_HASH")
                continue
            if k == "DASHBOARD_USER_HASH":
                if user_plain and not user_plain.startswith("PBKDF2$"):
                    new_lines.append(f"DASHBOARD_USER_HASH={hash_password(user_plain)}")
                else:
                    new_lines.append(line)
                handled_keys.add("DASHBOARD_USER_HASH")
                continue
            if k == "DASHBOARD_USER":
                handled_keys.add("DASHBOARD_USER")
                if user_plain:
                    new_lines.append(f"DASHBOARD_USER_HASH={hash_password(user_plain)}")
                    handled_keys.add("DASHBOARD_USER_HASH")
                continue
            if k in SENSITIVE_ENV_KEYS:
                plain_val = v
                if v.startswith("ENC$v1$"):
                    plain_val = decrypt_secret(v, old_password or password)
                enc_val = encrypt_secret(plain_val, password)
                new_lines.append(f"{k}={enc_val}")
                handled_keys.add(k)
            else:
                new_lines.append(line)

        if "DASHBOARD_PASSWORD_HASH" not in handled_keys:
            new_lines.append(f"DASHBOARD_PASSWORD_HASH={pw_hash}")

        _atomic_write_text(ENV_FILE, "\n".join(new_lines) + "\n")
        _DECRYPTED_ENV_CACHE.clear()


def unlock_with_password(password: str) -> bool:
    global _UNLOCKED_MASTER_PW
    with _CRYPTO_LOCK:
        _, raw_map = _read_raw_env_lines()
        plain_pw_in_env = raw_map.get("DASHBOARD_PASSWORD")
        pw_hash = raw_map.get("DASHBOARD_PASSWORD_HASH")

        if plain_pw_in_env:
            if not hmac.compare_digest(password, plain_pw_in_env):
                return False
            encrypt_env_file_with_password(password)
            _UNLOCKED_MASTER_PW = password
            return True

        if pw_hash:
            if not verify_password_hash(password, pw_hash):
                return False
            # If any sensitive key was added in plaintext, auto-encrypt it now
            needs_enc = any(
                (k in raw_map and raw_map[k] and not raw_map[k].startswith("ENC$v1$"))
                for k in SENSITIVE_ENV_KEYS
            ) or ("DASHBOARD_USER" in raw_map)
            if needs_enc:
                encrypt_env_file_with_password(password)
            _UNLOCKED_MASTER_PW = password
            _trigger_post_unlock_warmup()
            return True

        return False


def load_env():
    with _CRYPTO_LOCK:
        _, raw_map = _read_raw_env_lines()
        pw = _UNLOCKED_MASTER_PW or os.environ.get("DASHBOARD_MASTER_PW")
        if not pw and raw_map.get("DASHBOARD_PASSWORD"):
            pw = raw_map.get("DASHBOARD_PASSWORD")
            encrypt_env_file_with_password(pw)
            _, raw_map = _read_raw_env_lines()

        result = {}
        for k, v in raw_map.items():
            if v.startswith("ENC$v1$"):
                if not pw:
                    result[k] = ""
                else:
                    cache_key = (k, v, pw)
                    if cache_key in _DECRYPTED_ENV_CACHE:
                        result[k] = _DECRYPTED_ENV_CACHE[cache_key]
                    else:
                        try:
                            dec = decrypt_secret(v, pw)
                            _DECRYPTED_ENV_CACHE[cache_key] = dec
                            result[k] = dec
                        except Exception:
                            result[k] = ""
            else:
                result[k] = v
        return result


def summarize_ria_purchases(purchases: list, fx_rate: float = 1350.0) -> dict:
    count = len(purchases or [])
    total_krw = 0.0
    syms = set()
    for p in purchases or []:
        sym = (p.get("symbol") or "").strip().upper()
        if sym:
            syms.add(sym)
        curr = p.get("currency") or ("KRW" if is_kr_symbol(sym) else "USD")
        amt = to_float(p.get("purchaseAmount"), 0.0)
        if amt <= 0:
            amt = to_float(p.get("quantity"), 0.0) * to_float(p.get("price"), 0.0)
        if curr == "USD":
            total_krw += amt * fx_rate
        else:
            total_krw += amt
    return {
        "count": count,
        "totalAmountKrw": round(total_krw, 0),
        "distinctSymbolsCount": len(syms),
    }


def recompute_ria_items(purchases: list, sales: list = None) -> list:
    if not purchases:
        return []
    sales = sales or []
    sold_by_sym = {}
    for s in sales:
        sym = (s.get("symbol") or "").strip().upper()
        if sym:
            sold_by_sym[sym] = sold_by_sym.get(sym, 0.0) + to_float(s.get("quantity"), 0.0)

    purch_by_sym = {}
    for p in purchases:
        sym = (p.get("symbol") or "").strip().upper()
        qty = to_float(p.get("quantity"), 0.0)
        if not sym or qty <= 0:
            continue
        purch_by_sym.setdefault(sym, []).append(p)

    items = []
    for sym, plist in purch_by_sym.items():
        plist = sorted(plist, key=lambda x: str(x.get("boughtAt") or x.get("purchaseDate") or ""))
        total_sold = sold_by_sym.get(sym, 0.0)
        name = plist[0].get("name") or sym
        curr = plist[0].get("currency") or ("KRW" if is_kr_symbol(sym) else "USD")

        active_lots = []
        for p in plist:
            p_qty = to_float(p.get("quantity"), 0.0)
            p_price = to_float(p.get("price"), 0.0)
            p_date = (p.get("boughtAt") or p.get("purchaseDate") or "")[:10]
            if total_sold >= p_qty:
                total_sold -= p_qty
                continue
            elif total_sold > 0:
                rem_qty = p_qty - total_sold
                total_sold = 0.0
                active_lots.append({
                    "date": p_date,
                    "quantity": rem_qty,
                    "price": p_price,
                })
            else:
                active_lots.append({
                    "date": p_date,
                    "quantity": p_qty,
                    "price": p_price,
                })

        rem_total_qty = sum(l["quantity"] for l in active_lots)
        if rem_total_qty <= 0:
            continue

        rem_total_amt = sum(l["quantity"] * l["price"] for l in active_lots)
        avg_price = rem_total_amt / rem_total_qty if rem_total_qty > 0 else 0.0
        earliest_date = active_lots[0]["date"] if active_lots else ""

        items.append({
            "symbol": sym,
            "name": name,
            "currency": curr,
            "quantity": rem_total_qty,
            "averagePurchasePrice": round(avg_price, 4 if curr == "USD" else 0),
            "purchaseAmount": round(rem_total_amt, 2 if curr == "USD" else 0),
            "purchaseDate": earliest_date,
            "lots": active_lots,
        })
    return items


def load_ria_holdings():
    if not RIA_FILE.exists():
        return {"cashKrw": 0.0, "cashUsd": 0.0, "items": [], "purchases": [], "sales": []}
    try:
        data = json.loads(RIA_FILE.read_text(encoding="utf-8"))
        if isinstance(data, list):
            res = {"cashKrw": 0.0, "cashUsd": 0.0, "items": data, "purchases": [], "sales": []}
        else:
            res = {
                "cashKrw": float(data.get("cashKrw", 0.0)),
                "cashUsd": float(data.get("cashUsd", 0.0)),
                "items": data.get("items", []),
                "purchases": data.get("purchases", []),
                "sales": data.get("sales", []),
            }
        if res.get("purchases"):
            res["items"] = recompute_ria_items(res["purchases"], res.get("sales", []))
        return res
    except Exception:
        return {"cashKrw": 0.0, "cashUsd": 0.0, "items": [], "purchases": [], "sales": []}


def build_transfer_sell_orders(sales: list) -> list:
    """토스 종합계좌 → RIA 이관 후 매도한 내역을 종합계좌 기준 가상 SELL 체결로 변환 (보유수량·원금 역산용)."""
    orders = []
    for s in sales or []:
        sym = (s.get("symbol") or "").strip().upper()
        qty = to_float(s.get("quantity"), 0.0)
        if not sym or qty <= 0:
            continue
        curr = s.get("currency") or ("KRW" if is_kr_symbol(sym) else "USD")
        if curr == "USD":
            amount = to_float(s.get("sellAmountUsd"), 0.0)
            cost_native = to_float(s.get("purchaseAmountUsd"), 0.0)
        else:
            amount = to_float(s.get("sellAmountKrw"), 0.0)
            cost_native = to_float(s.get("purchaseAmountKrw"), 0.0)
        sold_at = (s.get("soldAt") or "").strip().replace(" ", "T")
        orders.append({
            "symbol": sym,
            "side": "SELL",
            "currency": curr,
            "synthetic": True,
            "costNative": cost_native,
            "orderedAt": sold_at,
            "execution": {
                "filledQuantity": qty,
                "filledAmount": amount,
                "filledAt": sold_at,
            },
        })
    return orders


def summarize_ria_sales(sales: list) -> dict:
    sell_krw = sum(to_float(s.get("sellAmountKrw"), 0.0) for s in sales or [])
    cost_krw = sum(to_float(s.get("purchaseAmountKrw"), 0.0) for s in sales or [])
    fee_krw = sum(to_float(s.get("commissionKrw"), 0.0) + to_float(s.get("taxKrw"), 0.0) for s in sales or [])
    profit_krw = sell_krw - cost_krw - fee_krw
    return {
        "count": len(sales or []),
        "sellAmountKrw": sell_krw,
        "purchaseAmountKrw": cost_krw,
        "feeKrw": fee_krw,
        "profitKrw": profit_krw,
        "returnRatePct": (profit_krw / cost_krw * 100.0) if cost_krw > 0 else 0.0,
    }


def save_ria_holdings(data):
    _atomic_write_text(RIA_FILE, json.dumps(data, ensure_ascii=False, indent=2))
    invalidate_dashboard_cache()


_CAPITAL_LOCK = threading.RLock()
_DIVIDEND_LOCK = threading.RLock()
_DIVIDEND_AUTO_CACHE = {}  # sym -> {ts, annualPerShare, months, monthlyAmounts, payoutCount, frequencyLabel, source}
DIVIDEND_CACHE_TTL_SEC = 86400.0  # 24 hours


def _classify_div_frequency(months):
    n = len(months or [])
    if n == 0:
        return "무배당"
    if n >= 10:
        return "월배당"
    if n == 4:
        return "분기배당"
    if n == 2:
        return "반기배당"
    if n == 1:
        return "연배당"
    return f"연 {n}회"


KR_ETF_MONTHLY_HINTS = {
    "0192S0",  # SOL 코스피200채권혼합50 (월배당)
}


def _fetch_naver_kr_dividend_fallback(symbol: str) -> dict:
    """Yahoo Finance에 분배금 이력이 누락된 국내 주식/ETF(신상·알파벳코드·채권혼합 등)용 네이버 금융 실시간 보완."""
    sym = str(symbol or "").strip().upper()
    url = f"https://m.stock.naver.com/api/stock/{urllib.parse.quote(sym)}/integration"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        stock_type = (data.get("stockEndType") or "").lower()
        stock_name = data.get("stockName") or ""
        etf_ind = data.get("etfKeyIndicator") or {}

        # 1) ETF: etfKeyIndicator.dividendYieldTtm + nav 활용
        if stock_type == "etf" and etf_ind:
            yt = to_float(etf_ind.get("dividendYieldTtm"), 0.0)
            nav = to_float(str(etf_ind.get("nav") or "0").replace(",", ""), 0.0)
            if yt > 0 and nav > 0:
                annual_per_share = round(nav * yt / 100.0)
                is_monthly = (sym in KR_ETF_MONTHLY_HINTS) or ("월배당" in stock_name) or ("월분배" in stock_name)
                months = list(range(1, 13)) if is_monthly else [1, 4, 7, 10]
                return {
                    "symbol": sym,
                    "yahooSymbol": f"NAVER:{sym}",
                    "mode": "PER_SHARE",
                    "value": annual_per_share,
                    "annualPerShare": annual_per_share,
                    "months": months,
                    "monthlyAmounts": {},
                    "payoutCount": len(months),
                    "frequencyLabel": _classify_div_frequency(months),
                    "source": "NAVER_AUTO",
                    "verified": True,
                    "cacheVersion": 2,
                    "ts": time.time(),
                }

        # 2) 일반 국내 주식: totalInfos의 주당배당금 / 배당수익률 확인
        div_amt = 0.0
        for ti in data.get("totalInfos") or []:
            code = ti.get("code") or ""
            val_str = str(ti.get("value") or "").replace(",", "").replace("원", "").replace("%", "").strip()
            if code in ("dividend", "dividendPerShare"):
                div_amt = to_float(val_str, 0.0)
        if div_amt > 0:
            months = [4]
            return {
                "symbol": sym,
                "yahooSymbol": f"NAVER:{sym}",
                "mode": "PER_SHARE",
                "value": round(div_amt),
                "annualPerShare": round(div_amt),
                "months": months,
                "monthlyAmounts": {},
                "payoutCount": 1,
                "frequencyLabel": "연배당",
                "source": "NAVER_AUTO",
                "verified": True,
                "cacheVersion": 2,
                "ts": time.time(),
            }
    except Exception:
        pass
    return None


def _fetch_yahoo_dividend_single(symbol: str, currency: str = "KRW") -> dict:
    sym = str(symbol or "").strip().upper()
    is_kr = (currency == "KRW") or is_kr_symbol(sym)
    if is_kr:
        candidates = [f"{sym}.KS", f"{sym}.KQ"]
    else:
        candidates = [sym.replace(".", "-")]

    hosts = ["query1.finance.yahoo.com", "query2.finance.yahoo.com"]
    got_valid_response = False

    for y_sym in candidates:
        for attempt in range(3):
            host = hosts[attempt % len(hosts)]
            url = (
                f"https://{host}/v8/finance/chart/"
                f"{urllib.parse.quote(y_sym)}?range=1y&interval=1mo&events=div"
            )
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                    "Accept": "application/json",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=8) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                results = (payload.get("chart") or {}).get("result") or []
                if not results:
                    break  # symbol not found on this suffix (.KS), try next (.KQ)
                got_valid_response = True
                res = results[0]
                divs_dict = ((res.get("events") or {}).get("dividends") or {})
                divs = list(divs_dict.values())
                monthly_map = {}
                total_amt = 0.0
                for d in divs:
                    amt = to_float(d.get("amount"), 0.0)
                    ts = d.get("date")
                    if amt <= 0 or not ts:
                        continue
                    m = datetime.datetime.fromtimestamp(int(ts)).month
                    monthly_map[str(m)] = round(monthly_map.get(str(m), 0.0) + amt, 6)
                    total_amt += amt
                months = sorted(int(k) for k in monthly_map.keys())
                if total_amt > 0:
                    return {
                        "symbol": sym,
                        "yahooSymbol": y_sym,
                        "mode": "PER_SHARE",
                        "value": round(total_amt, 4),
                        "annualPerShare": round(total_amt, 4),
                        "months": months,
                        "monthlyAmounts": monthly_map,
                        "payoutCount": len(divs),
                        "frequencyLabel": _classify_div_frequency(months),
                        "source": "YAHOO_AUTO",
                        "verified": True,
                        "cacheVersion": 2,
                        "ts": time.time(),
                    }
                # Yahoo returned 0 dividends -> break to try Naver fallback if KR
                break
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    break  # wrong suffix (.KS vs .KQ), try next candidate immediately
                if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                    time.sleep(0.7 * (attempt + 1))
                    continue
                break
            except Exception:
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                break

    # 국내 종목/ETF인데 Yahoo에서 배당이 0이거나 누락된 경우 네이버 금융 실시간 API로 2차 보완
    if is_kr:
        naver_res = _fetch_naver_kr_dividend_fallback(sym)
        if naver_res:
            return naver_res

    return {
        "symbol": sym,
        "yahooSymbol": "",
        "mode": "PER_SHARE",
        "value": 0.0,
        "annualPerShare": 0.0,
        "months": [],
        "monthlyAmounts": {},
        "payoutCount": 0,
        "frequencyLabel": "무배당" if got_valid_response else "조회 실패",
        "source": "YAHOO_AUTO",
        "verified": got_valid_response,
        "cacheVersion": 2,
        "ts": time.time(),
    }


def _load_dividend_auto_cache():
    global _DIVIDEND_AUTO_CACHE
    with _DIVIDEND_LOCK:
        if not _DIVIDEND_AUTO_CACHE and DIVIDEND_CACHE_FILE.exists():
            try:
                loaded = json.loads(DIVIDEND_CACHE_FILE.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    _DIVIDEND_AUTO_CACHE = loaded
            except Exception:
                _DIVIDEND_AUTO_CACHE = {}
        return _DIVIDEND_AUTO_CACHE


def fetch_auto_dividends(symbol_currency_pairs, force_refresh=False):
    cache = _load_dividend_auto_cache()
    now = time.time()
    to_fetch = []
    for sym, curr in symbol_currency_pairs:
        s = str(sym or "").strip().upper()
        if not s:
            continue
        entry = cache.get(s)
        is_stale = (
            force_refresh
            or not entry
            or not entry.get("verified")
            or entry.get("cacheVersion", 1) < 2
            or (now - to_float(entry.get("ts"), 0.0) > DIVIDEND_CACHE_TTL_SEC)
        )
        if is_stale:
            to_fetch.append((s, curr))

    if to_fetch:
        unique_fetch = list({s: c for s, c in to_fetch}.items())

        def _throttled_fetch(idx_sc):
            idx, (s, c) = idx_sc
            if idx > 0:
                time.sleep(0.22 * (idx % 2) + 0.12)
            return _fetch_yahoo_dividend_single(s, c)

        with ThreadPoolExecutor(max_workers=2) as ex:
            fetched = list(ex.map(_throttled_fetch, enumerate(unique_fetch)))

        changed = False
        with _DIVIDEND_LOCK:
            for item in fetched:
                # Only persist verified responses (never cache 429/network errors as 무배당!)
                if item.get("verified"):
                    cache[item["symbol"]] = item
                    changed = True
            if changed:
                try:
                    _atomic_write_text(
                        DIVIDEND_CACHE_FILE,
                        json.dumps(cache, ensure_ascii=False, indent=2),
                    )
                except Exception:
                    pass
    return dict(cache)


def load_dividend_config(symbol_currency_pairs=None, force_refresh=False):
    with _DIVIDEND_LOCK:
        custom = {}
        if DIVIDEND_FILE.exists():
            try:
                loaded = json.loads(DIVIDEND_FILE.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    custom = loaded.get("symbols") if isinstance(loaded.get("symbols"), dict) else loaded
            except Exception:
                custom = {}
    auto_map = (
        fetch_auto_dividends(symbol_currency_pairs, force_refresh=force_refresh)
        if symbol_currency_pairs
        else dict(_load_dividend_auto_cache())
    )
    return {
        "auto": auto_map,
        "symbols": custom,
    }


def save_dividend_config(symbols_map):
    with _DIVIDEND_LOCK:
        payload = {
            "updatedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
            "symbols": symbols_map,
        }
        _atomic_write_text(DIVIDEND_FILE, json.dumps(payload, ensure_ascii=False, indent=2))

KR_FIXED_HOLIDAYS = {
    (1, 1),   # 신정
    (3, 1),   # 삼일절
    (5, 5),   # 어린이날
    (6, 6),   # 현충일
    (8, 15),  # 광복절
    (10, 3),  # 개천절
    (10, 9),  # 한글날
    (12, 25), # 성탄절
}

# 음력 공휴일(설날/부처님오신날/추석), 대체공휴일 및 전국선거일 (2026~2030)
KR_EXTRA_HOLIDAYS = {
    # 2026
    "2026-02-16", "2026-02-17", "2026-02-18",
    "2026-03-02", "2026-05-24", "2026-05-25",
    "2026-06-03", "2026-08-17",
    "2026-09-24", "2026-09-25", "2026-09-26",
    "2026-10-05",
    # 2027
    "2027-02-06", "2027-02-07", "2027-02-08", "2027-02-09",
    "2027-05-13", "2027-08-16",
    "2027-09-14", "2027-09-15", "2027-09-16",
    "2027-10-04", "2027-10-11", "2027-12-27",
    # 2028
    "2028-01-26", "2028-01-27", "2028-01-28",
    "2028-04-12", "2028-05-02",
    "2028-10-02", "2028-10-03", "2028-10-04", "2028-10-05",
    # 2029
    "2029-02-12", "2029-02-13", "2029-02-14",
    "2029-05-07", "2029-05-20", "2029-05-21",
    "2029-09-21", "2029-09-22", "2029-09-23", "2029-09-24",
    # 2030
    "2030-02-02", "2030-02-03", "2030-02-04", "2030-02-05",
    "2030-05-09", "2030-06-05",
    "2030-09-11", "2030-09-12", "2030-09-13",
}


def is_kr_non_business_day(d: datetime.date) -> bool:
    if d.weekday() >= 5:  # Saturday(5), Sunday(6)
        return True
    if (d.month, d.day) in KR_FIXED_HOLIDAYS:
        return True
    if d.strftime("%Y-%m-%d") in KR_EXTRA_HOLIDAYS:
        return True
    return False


def resolve_recurring_deposit_date(year: int, month: int, day_of_month: int, holiday_rule: str = "PREV_BUSINESS_DAY") -> datetime.date:
    # Clamp day_of_month to the last day of the given month
    next_month = datetime.date(year + (1 if month == 12 else 0), 1 if month == 12 else month + 1, 1)
    last_day = (next_month - datetime.timedelta(days=1)).day
    d = datetime.date(year, month, min(max(1, int(day_of_month)), last_day))
    if holiday_rule == "PREV_BUSINESS_DAY":
        while is_kr_non_business_day(d):
            d -= datetime.timedelta(days=1)
    elif holiday_rule == "NEXT_BUSINESS_DAY":
        while is_kr_non_business_day(d):
            d += datetime.timedelta(days=1)
    return d


def load_capital_ledger():
    with _CAPITAL_LOCK:
        if not CAPITAL_FILE.exists():
            return {"baseSummary": {}, "manualTransactions": [], "recurringRules": []}
        try:
            data = json.loads(CAPITAL_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return {"baseSummary": {}, "manualTransactions": [], "recurringRules": []}
            data.setdefault("baseSummary", {})
            data.setdefault("manualTransactions", [])
            data.setdefault("recurringRules", [])
            return data
        except Exception:
            return {"baseSummary": {}, "manualTransactions": [], "recurringRules": []}


def save_capital_ledger(data):
    with _CAPITAL_LOCK:
        _atomic_write_text(CAPITAL_FILE, json.dumps(data, ensure_ascii=False, indent=2))
        invalidate_dashboard_cache()


def sync_recurring_capital_transactions(ledger=None):
    with _CAPITAL_LOCK:
        if ledger is None:
            ledger = load_capital_ledger()
        rules = ledger.get("recurringRules") or []
        if not rules:
            return ledger

        manual_txs = ledger.setdefault("manualTransactions", [])
        existing_ids = {t.get("id") for t in manual_txs if t.get("id")}
        skipped_ids = set(ledger.get("skippedAutoIds") or [])

        today = datetime.date.today()
        changed = False

        for rule in rules:
            if not rule.get("enabled", True):
                continue
            rule_id = (rule.get("id") or "").strip()
            start_ym = (rule.get("startMonth") or "").strip()
            amount = to_float(rule.get("amount"), 0.0)
            day_of_month = int(rule.get("dayOfMonth") or 21)
            holiday_rule = (rule.get("holidayRule") or "PREV_BUSINESS_DAY").strip().upper()
            tx_type = (rule.get("type") or "DEPOSIT").strip().upper()
            account = (rule.get("account") or "기타").strip()
            memo_base = (rule.get("memo") or "정기 자동적립").strip()

            if not rule_id or amount <= 0 or len(start_ym) != 7 or "-" not in start_ym:
                continue

            try:
                y, m = int(start_ym[:4]), int(start_ym[5:7])
            except ValueError:
                continue

            end_ym = (rule.get("endMonth") or "").strip()

            while (y, m) <= (today.year, today.month):
                ym_str = f"{y:04d}-{m:02d}"
                if end_ym and ym_str > end_ym:
                    break
                eff_date = resolve_recurring_deposit_date(y, m, day_of_month, holiday_rule)
                if eff_date <= today:
                    tx_id = f"auto_{rule_id}_{ym_str}"
                    if tx_id not in existing_ids and tx_id not in skipped_ids:
                        manual_txs.append({
                            "id": tx_id,
                            "date": eff_date.strftime("%Y-%m-%d"),
                            "type": tx_type,
                            "account": account,
                            "amount": amount,
                            "memo": f"{memo_base} ({ym_str})",
                            "autoGenerated": True,
                            "ruleId": rule_id,
                            "ruleMonth": ym_str,
                            "createdAt": time.strftime("%Y-%m-%d %H:%M:%S"),
                        })
                        existing_ids.add(tx_id)
                        changed = True
                if m == 12:
                    y += 1
                    m = 1
                else:
                    m += 1

        if changed:
            manual_txs.sort(key=lambda t: (t.get("date") or "", t.get("createdAt") or ""), reverse=True)
            save_capital_ledger(ledger)
        return ledger


def get_capital_summary():
    ledger = sync_recurring_capital_transactions(load_capital_ledger())
    base_summary = ledger.get("baseSummary", {})
    manual_txs = ledger.get("manualTransactions", [])

    base_net = sum(item.get("net", 0) for item in base_summary.values())
    manual_deposits = sum(
        to_float(tx.get("amount", 0))
        for tx in manual_txs
        if tx.get("type") == "DEPOSIT"
    )
    manual_withdraws = sum(
        to_float(tx.get("amount", 0))
        for tx in manual_txs
        if tx.get("type") == "WITHDRAW"
    )
    manual_net = manual_deposits - manual_withdraws

    total_net = base_net + manual_net
    return {
        "baseNetKrw": base_net,
        "manualDepositsKrw": manual_deposits,
        "manualWithdrawsKrw": manual_withdraws,
        "manualNetKrw": manual_net,
        "totalNetCapitalKrw": total_net,
        "baseSummary": base_summary,
        "manualTransactions": manual_txs,
        "recurringRules": ledger.get("recurringRules", []),
    }


class TossApiClient:
    def __init__(self):
        self._lock = threading.Lock()
        self._access_token = None
        self._token_expires_at = 0
        self._accounts_cache = None
        self._accounts_cached_at = 0
        self._universe_cache = None
        self._universe_lock = threading.Lock()
        self._candles_cache = {}
        self._candles_lock = threading.Lock()
        self._orders_cache = {}
        self._orders_lock = threading.Lock()

    def _get_credentials(self):
        env = load_env()
        client_id = env.get("TOSS_CLIENT_ID") or os.environ.get("TOSS_CLIENT_ID", "")
        client_secret = env.get("TOSS_CLIENT_SECRET") or os.environ.get("TOSS_CLIENT_SECRET", "")
        return client_id, client_secret

    def get_token(self, force_refresh=False):
        with self._lock:
            now = time.time()
            if not force_refresh and self._access_token and now < self._token_expires_at - 60:
                return self._access_token

            client_id, client_secret = self._get_credentials()
            if not client_id or not client_secret:
                raise RuntimeError("TOSS_CLIENT_ID 또는 TOSS_CLIENT_SECRET이 설정되지 않았습니다.")

            body = urllib.parse.urlencode({
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            }).encode("utf-8")

            req = urllib.request.Request(
                f"{TOSS_BASE_URL}/oauth2/token",
                data=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self._access_token = data["access_token"]
                expires_in = int(data.get("expires_in", 86400))
                self._token_expires_at = now + expires_in
                return self._access_token

    def request(self, path, query=None, account_seq=None, retry_auth=True):
        token = self.get_token(force_refresh=False)
        url = f"{TOSS_BASE_URL}{path}"
        if query:
            clean_q = {k: v for k, v in query.items() if v is not None and v != ""}
            if clean_q:
                url += "?" + urllib.parse.urlencode(clean_q)

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        if account_seq is not None:
            headers["X-Tossinvest-Account"] = str(account_seq)

        last_err = None
        for attempt in range(4):
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code == 401 and retry_auth:
                    self.get_token(force_refresh=True)
                    return self.request(path, query=query, account_seq=account_seq, retry_auth=False)
                err_body = e.read().decode("utf-8", errors="replace")
                if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                    time.sleep(0.45 * (attempt + 1))
                    continue
                try:
                    err_json = json.loads(err_body)
                except Exception:
                    err_json = {"error": {"code": f"HTTP_{e.code}", "message": err_body}}
                raise RuntimeError(json.dumps(err_json, ensure_ascii=False))
            except Exception as ex:
                last_err = ex
                if attempt < 3:
                    time.sleep(0.35 * (attempt + 1))
                    continue
                raise last_err

    def get_accounts(self, force_refresh=False):
        now = time.time()
        if not force_refresh and self._accounts_cache and (now - self._accounts_cached_at < 300):
            return self._accounts_cache
        resp = self.request("/api/v1/accounts")
        self._accounts_cache = resp.get("result", [])
        self._accounts_cached_at = now
        return self._accounts_cache

    def get_daily_candles_extended(self, symbol, pages=4, force_refresh=False):
        now = time.time()
        disk_cache_file = BASE_DIR / "candles_cache.json"
        with self._candles_lock:
            if not self._candles_cache and disk_cache_file.exists():
                try:
                    loaded = json.loads(disk_cache_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        self._candles_cache = loaded
                except Exception:
                    pass
            cached = self._candles_cache.get(symbol)
            min_expected = 150 if pages > 1 else 20
            if (
                not force_refresh
                and cached
                and (now - cached.get("ts", 0) < 21600)
                and len(cached.get("candles") or []) >= min_expected
                and cached.get("pages", 1) >= pages
            ):
                return cached["candles"]

        all_candles = []
        before = None
        for page_idx in range(pages):
            if page_idx > 0:
                time.sleep(0.08)
            q = {"symbol": symbol, "interval": "1d", "count": "200", "adjusted": "true"}
            if before:
                q["before"] = before
            try:
                res = self.request("/api/v1/candles", query=q).get("result", {})
            except Exception:
                break
            batch = res.get("candles") or []
            if not batch:
                break
            if all_candles and batch[0].get("timestamp") == all_candles[-1].get("timestamp"):
                batch = batch[1:]
            all_candles.extend(batch)
            nxt = res.get("nextBefore")
            if not nxt or len(batch) < 50:
                break
            before = nxt

        if all_candles:
            with self._candles_lock:
                prev_entry = self._candles_cache.get(symbol) or {}
                prev_candles = prev_entry.get("candles") or []
                prev_pages = prev_entry.get("pages", 1)
                if prev_candles and pages < prev_pages:
                    seen_ts = {c.get("timestamp") for c in all_candles if c.get("timestamp")}
                    merged_candles = list(all_candles) + [
                        c for c in prev_candles if c.get("timestamp") not in seen_ts
                    ]
                    self._candles_cache[symbol] = {
                        "ts": now,
                        "pages": prev_pages,
                        "candles": merged_candles,
                    }
                else:
                    self._candles_cache[symbol] = {
                        "ts": now,
                        "pages": max(pages, prev_pages),
                        "candles": all_candles,
                    }
                try:
                    _atomic_write_text(
                        disk_cache_file,
                        json.dumps(self._candles_cache, ensure_ascii=False),
                    )
                except Exception:
                    pass
        return all_candles

    def ensure_universe_loaded(self):
        cache_file = BASE_DIR / "universe_cache.json"
        if self._universe_cache is not None:
            return
        if cache_file.exists():
            try:
                self._universe_cache = json.loads(cache_file.read_text(encoding="utf-8"))
                if self._universe_cache:
                    return
            except Exception:
                pass

        with self._universe_lock:
            if self._universe_cache is not None:
                return
            markets = ["KOSPI", "KOSDAQ", "NASDAQ", "NYSE", "AMEX"]
            universe = []
            for idx, mkt in enumerate(markets):
                if idx > 0:
                    time.sleep(1.05)
                try:
                    r = self.request("/api/v1/stocks/all", {"market": mkt, "status": "ACTIVE"})
                    items = r.get("result", [])
                    country = "KR" if mkt in ("KOSPI", "KOSDAQ", "KR_ETC") else "US"
                    currency = "KRW" if country == "KR" else "USD"
                    for it in items:
                        it["market"] = mkt
                        it["marketCountry"] = country
                        it["currency"] = currency
                    universe.extend(items)
                except Exception:
                    pass
            if universe:
                self._universe_cache = universe
                try:
                    cache_file.write_text(json.dumps(universe, ensure_ascii=False), encoding="utf-8")
                except Exception:
                    pass

    def search_stocks(self, query_str):
        q = (query_str or "").strip().lower()
        if not q:
            return []

        self.ensure_universe_loaded()
        universe = self._universe_cache or []

        exact_matches = []
        partial_matches = []
        for s in universe:
            sym = (s.get("symbol") or "").lower()
            name = (s.get("name") or "").lower()
            if sym == q or name == q:
                exact_matches.append(s)
            elif q in sym or q in name:
                partial_matches.append(s)
                if len(partial_matches) >= 30:
                    break
        return (exact_matches + partial_matches)[:25]

    def resolve_stock_info_map(self, symbols):
        clean_syms = list({(s or "").strip().upper() for s in symbols if s})
        if not clean_syms:
            return {}

        self.ensure_universe_loaded()
        universe = self._universe_cache or []
        uni_map = {(s.get("symbol") or "").upper(): s for s in universe}

        result_map = {}
        missing = []
        for sym in clean_syms:
            if sym in uni_map:
                result_map[sym] = uni_map[sym]
            else:
                missing.append(sym)

        if missing:
            try:
                resp = self.request("/api/v1/stocks", {"symbols": ",".join(missing[:200])})
                for s in resp.get("result", []):
                    result_map[s["symbol"].upper()] = s
            except Exception:
                pass
        return result_map

    def get_all_filled_orders(self, account_seq, force_refresh=False):
        all_closed = self.get_all_closed_orders(account_seq, force_refresh=force_refresh)
        return [
            o for o in all_closed if o.get("status") in ("FILLED", "PARTIAL_FILLED")
        ]

    def get_all_closed_orders(self, account_seq, force_refresh=False):
        now = time.time()
        with self._orders_lock:
            cached = self._orders_cache.get(account_seq)
            if not force_refresh and cached and (now - cached["ts"] < 300) and "all_closed" in cached:
                return cached["all_closed"]

        all_orders = []
        cursor = None
        for _ in range(10):
            q = {"status": "CLOSED", "limit": "100"}
            if cursor:
                q["cursor"] = cursor
            try:
                res = self.request("/api/v1/orders", query=q, account_seq=account_seq).get("result", {})
            except Exception:
                break
            batch = res.get("orders") or []
            all_orders.extend(batch)
            if not res.get("hasNext") or not res.get("nextCursor"):
                break
            cursor = res.get("nextCursor")

        filled = [
            o for o in all_orders if o.get("status") in ("FILLED", "PARTIAL_FILLED")
        ]
        with self._orders_lock:
            self._orders_cache[account_seq] = {
                "ts": now,
                "orders": filled,
                "all_closed": all_orders,
            }
        return all_orders


toss_client = TossApiClient()

KIS_BASE_URL = "https://openapi.koreainvestment.com:9443"
KIS_TOKENS_PATH = BASE_DIR / "kis_tokens.json"


class KisApiClient:
    def __init__(self):
        self._lock = threading.Lock()
        self._balance_cache = {"ts": 0.0, "data": None}
        self._orders_cache = {}
        self._inferred_dates = {}
        self._start_auto_renewal_daemon()

    def _get_token_key(self, acc):
        appkey = (acc.get("appkey") or "").strip()
        cano = (acc.get("cano") or "").strip()
        if appkey:
            return f"key_{appkey[:12]}"
        return cano or "default"

    def _start_auto_renewal_daemon(self):
        """만료 전 사전 자동 갱신 백그라운드 데몬 (10분마다 주기적 점검, 만료 2시간 전 자동 재발급)."""
        def _worker():
            time.sleep(8)
            while True:
                try:
                    self.auto_renew_tokens_if_needed(lead_time_seconds=7200)
                except Exception as e:
                    pass
                time.sleep(600)

        t = threading.Thread(target=_worker, daemon=True, name="KisTokenAutoRenewal")
        t.start()

    def auto_renew_tokens_if_needed(self, lead_time_seconds=7200):
        """만료 예정 시점(기본 2시간 전) 도래 시 사전에 자동으로 토큰을 발급/갱신."""
        configs = self.get_account_configs()
        if not configs:
            return
        now = time.time()
        for acc in configs:
            try:
                tokens = self._load_tokens()
                token_key = self._get_token_key(acc)
                cano = acc.get("cano", "")
                tinfo = tokens.get(token_key) or tokens.get(cano) or {}
                exp = tinfo.get("expires_at", 0)
                if not tinfo.get("access_token") or exp <= now + lead_time_seconds:
                    label = acc.get("label") or acc.get("id")
                    rem_hours = max(0.0, (exp - now) / 3600.0)
                    print(f"[KIS Auto-Renew] 계좌 {label}({cano}) 토큰 사전 자동 갱신 진행 (잔여: {rem_hours:.1f}시간)...")
                    self.get_token(acc, force_refresh=True)
                    print(f"[KIS Auto-Renew] 계좌 {label}({cano}) 토큰 사전 자동 갱신 완료!")
            except Exception as e:
                print(f"[KIS Auto-Renew] 계좌 {acc.get('id')} 사전 갱신 오류: {e}")

    def get_account_configs(self):
        env = load_env()
        configs = [
            {
                "id": "KIS_1",
                "cano": env.get("KIS_1_CANO", ""),
                "prdt": env.get("KIS_1_PRDT", "22"),
                "label": env.get("KIS_1_LABEL", "한투 연금저축"),
                "short": "한투연금",
                "appkey": env.get("KIS_1_APP_KEY", ""),
                "appsecret": env.get("KIS_1_APP_SECRET", ""),
                "supportsOrders": True,
            },
            {
                "id": "KIS_2",
                "cano": env.get("KIS_2_CANO", ""),
                "prdt": env.get("KIS_2_PRDT", "01"),
                "label": env.get("KIS_2_LABEL", "한투 ISA"),
                "short": "한투ISA",
                "appkey": env.get("KIS_2_APP_KEY", ""),
                "appsecret": env.get("KIS_2_APP_SECRET", ""),
                "supportsOrders": True,
            },
            {
                "id": "KIS_3",
                "cano": env.get("KIS_3_CANO", ""),
                "prdt": env.get("KIS_3_PRDT", "29"),
                "label": env.get("KIS_3_LABEL", "한투 IRP"),
                "short": "한투IRP",
                "appkey": env.get("KIS_3_APP_KEY", ""),
                "appsecret": env.get("KIS_3_APP_SECRET", ""),
                "supportsOrders": False,
            },
            {
                "id": "KIS_4",
                "cano": env.get("KIS_4_CANO", ""),
                "prdt": env.get("KIS_4_PRDT", "01"),
                "label": env.get("KIS_4_LABEL", "한투 위탁"),
                "short": "한투위탁",
                "appkey": env.get("KIS_4_APP_KEY", ""),
                "appsecret": env.get("KIS_4_APP_SECRET", ""),
                "supportsOrders": True,
            },
        ]
        return [c for c in configs if c.get("cano") and c.get("appkey") and c.get("appsecret")]

    def _load_tokens(self):
        if KIS_TOKENS_PATH.exists():
            try:
                raw_text = KIS_TOKENS_PATH.read_text(encoding="utf-8").strip()
                pw = _UNLOCKED_MASTER_PW or os.environ.get("DASHBOARD_MASTER_PW")
                if raw_text.startswith("ENC$v1$"):
                    if not pw:
                        return {}
                    raw_text = decrypt_secret(raw_text, pw)
                data = json.loads(raw_text)
                if pw and not KIS_TOKENS_PATH.read_text(encoding="utf-8").strip().startswith("ENC$v1$"):
                    self._save_tokens(data)
                return data
            except Exception:
                pass
        return {}

    def _save_tokens(self, tokens):
        try:
            raw_json = json.dumps(tokens, ensure_ascii=False, indent=2)
            pw = _UNLOCKED_MASTER_PW or os.environ.get("DASHBOARD_MASTER_PW")
            if pw:
                _atomic_write_text(KIS_TOKENS_PATH, encrypt_secret(raw_json, pw))
            else:
                _atomic_write_text(KIS_TOKENS_PATH, raw_json)
        except Exception:
            pass

    def get_token(self, acc, force_refresh=False):
        token_key = self._get_token_key(acc)
        cano = acc.get("cano", "")
        now = time.time()
        with self._lock:
            tokens = self._load_tokens()
            token_info = tokens.get(token_key) or tokens.get(cano) or {}
            # 강제 갱신이 아니고, 최소 10분 이상 유효 기간이 남아있다면 캐시된 토큰 사용
            if not force_refresh and token_info.get("access_token") and token_info.get("expires_at", 0) > now + 600:
                return token_info["access_token"]

            req = urllib.request.Request(
                f"{KIS_BASE_URL}/oauth2/tokenP",
                data=json.dumps({
                    "grant_type": "client_credentials",
                    "appkey": acc["appkey"],
                    "appsecret": acc["appsecret"],
                }).encode("utf-8"),
                headers={"Content-Type": "application/json; charset=utf-8"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            tok = data["access_token"]
            exp = int(data.get("expires_in", 86400))
            exp_time = now + exp
            exp_str = data.get("access_token_token_expired")
            if exp_str:
                try:
                    dt = datetime.datetime.strptime(exp_str.strip(), "%Y-%m-%d %H:%M:%S")
                    exp_time = dt.timestamp()
                except Exception:
                    pass

            token_data = {
                "access_token": tok,
                "expires_at": exp_time,
                "expires_at_str": exp_str or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(exp_time)),
                "issued_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "appkey_prefix": acc["appkey"][:6] if acc.get("appkey") else "",
            }
            tokens[token_key] = token_data
            if cano:
                tokens[cano] = token_data
            self._save_tokens(tokens)
            return tok

    def request_get(self, acc, path, tr_id, params, tr_cont="", with_headers=False):
        tok = self.get_token(acc, force_refresh=False)
        qs = urllib.parse.urlencode(params)
        url = f"{KIS_BASE_URL}{path}?{qs}"
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "authorization": f"Bearer {tok}",
            "appkey": acc["appkey"],
            "appsecret": acc["appsecret"],
            "tr_id": tr_id,
            "custtype": "P",
        }
        if tr_cont:
            headers["tr_cont"] = tr_cont
        for attempt in range(4):
            try:
                req = urllib.request.Request(url, headers=headers, method="GET")
                with urllib.request.urlopen(req, timeout=15) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
                    resp_tr_cont = (resp.headers.get("tr_cont") or "").strip()

                # 토큰 만료/유효성 오류 감지 시 즉시 자동 재발급 후 재시도
                msg_cd = res.get("msg_cd", "")
                msg1 = res.get("msg1", "")
                is_token_expired = (
                    msg_cd in ("EGW00121", "EGW00122", "EGW00123", "EGW00124", "EGW00125")
                    or "만료된 token" in msg1
                    or "유효하지 않은 token" in msg1
                    or ("토큰" in msg1 and "만료" in msg1)
                )
                if is_token_expired and attempt < 3:
                    print(f"[KIS] 토큰 만료 감지 ({msg_cd}: {msg1}). 즉시 자동 재발급 후 재시도...")
                    tok = self.get_token(acc, force_refresh=True)
                    headers["authorization"] = f"Bearer {tok}"
                    time.sleep(0.5)
                    continue

                # Retry if KIS returns SESSION FULL (rt_cd == "9")
                if res.get("rt_cd") == "9" and attempt < 3:
                    time.sleep(0.65 * (attempt + 1))
                    continue
                return (res, resp_tr_cont) if with_headers else res

            except urllib.error.HTTPError as e:
                if e.code in (401, 403) and attempt < 3:
                    print(f"[KIS] HTTP {e.code} 인증 오류 감지. 즉시 토큰 자동 재발급 후 재시도...")
                    tok = self.get_token(acc, force_refresh=True)
                    headers["authorization"] = f"Bearer {tok}"
                    time.sleep(0.5)
                    continue
                if attempt < 3:
                    time.sleep(0.65 * (attempt + 1))
                else:
                    return ({}, "") if with_headers else {}

            except Exception:
                if attempt < 3:
                    time.sleep(0.65 * (attempt + 1))
                else:
                    return ({}, "") if with_headers else {}
        return ({}, "") if with_headers else {}

    def fetch_all_accounts_data(self, force=False):
        now = time.time()
        if not force and self._balance_cache["data"] and (now - self._balance_cache["ts"] < 25):
            return self._balance_cache["data"]

        configs = self.get_account_configs()
        accounts_summary = []
        items_by_acc = {}
        cash_by_acc = {}

        for acc in configs:
            acc_id = acc["id"]
            items_by_acc[acc_id] = []
            cash_by_acc[acc_id] = 0.0

            res = self.request_get(
                acc,
                "/uapi/domestic-stock/v1/trading/inquire-balance",
                "TTTC8434R",
                {
                    "CANO": acc["cano"],
                    "ACNT_PRDT_CD": acc["prdt"],
                    "AFHR_FLPR_YN": "N",
                    "OFL_YN": "",
                    "INQR_DVSN": "02",
                    "UNPR_DVSN": "01",
                    "FUND_STTL_ICLD_YN": "N",
                    "FNCG_AMT_AUTO_RDPT_YN": "N",
                    "PRCS_DVSN": "00",
                    "CTX_AREA_FK100": "",
                    "CTX_AREA_NK100": "",
                },
            )
            out1 = res.get("output1") or []
            out2 = res.get("output2") or []
            if out2:
                o2 = out2[0]
                cash_by_acc[acc_id] = to_float(
                    o2.get("prvs_rcdl_excc_amt") or o2.get("dnca_tot_amt"), 0.0
                )

            for row in out1:
                qty = to_float(row.get("hldg_qty"), 0.0)
                if qty <= 0:
                    continue
                sym = (row.get("pdno") or "").strip().upper()
                name = (row.get("prdt_name") or sym).strip()
                avg_price = to_float(row.get("pchs_avg_pric"), 0.0)
                purch_amt = to_float(row.get("pchs_amt"), qty * avg_price)
                last_price = to_float(row.get("prpr"), avg_price)
                val_amt = to_float(row.get("evlu_amt"), qty * last_price)
                pl_val = to_float(row.get("evlu_pfls_amt"), val_amt - purch_amt)
                pl_rate_pct = to_float(
                    row.get("evlu_pfls_rt"),
                    (pl_val / purch_amt * 100.0) if purch_amt > 0 else 0.0,
                )
                dpl_rate_pct = to_float(row.get("fltt_rt"), 0.0)
                dpl_per_share = to_float(row.get("bfdy_cprs_icdc"), 0.0)
                if dpl_rate_pct == 0.0 and dpl_per_share != 0.0 and (last_price - dpl_per_share) > 0:
                    dpl_rate_pct = (dpl_per_share / (last_price - dpl_per_share)) * 100.0
                dpl_val = dpl_per_share * qty

                # Commission & Tax (ETFs in KR and pension/IRP accounts have 0% transaction tax)
                comm = round(val_amt * 0.00015)
                tax = 0.0
                total_cost = comm + tax
                val_after = val_amt - total_cost
                pl_after = val_after - purch_amt
                pl_rate_after = (pl_after / purch_amt * 100.0) if purch_amt > 0 else 0.0

                cache_key = (acc_id, sym, round(avg_price))
                if cache_key not in self._inferred_dates:
                    self._inferred_dates[cache_key] = infer_ria_purchase_date(sym, avg_price)
                purch_date = self._inferred_dates[cache_key]

                items_by_acc[acc_id].append({
                    "symbol": sym,
                    "name": name,
                    "accountTag": acc_id,
                    "accountLabel": acc["label"],
                    "shortLabel": acc["short"],
                    "purchaseDate": purch_date,
                    "marketCountry": "KR",
                    "currency": "KRW",
                    "quantity": qty,
                    "lastPrice": last_price,
                    "averagePurchasePrice": avg_price,
                    "lastPriceKrw": last_price,
                    "averagePurchasePriceKrw": avg_price,
                    "purchaseAmount": purch_amt,
                    "marketValue": val_amt,
                    "marketValueAfterCost": val_after,
                    "profitLoss": pl_val,
                    "profitLossAfterCost": pl_after,
                    "returnRatePct": pl_rate_pct,
                    "returnRateAfterCostPct": pl_rate_after,
                    "dailyProfitLoss": dpl_val,
                    "dailyReturnRatePct": dpl_rate_pct,
                    "commission": comm,
                    "tax": tax,
                    "totalCost": total_cost,
                    "purchaseAmountKrw": purch_amt,
                    "marketValueKrw": val_amt,
                    "marketValueAfterCostKrw": val_after,
                    "profitLossKrw": pl_val,
                    "profitLossAfterCostKrw": pl_after,
                    "dailyProfitLossKrw": dpl_val,
                    "totalCostKrw": total_cost,
                    "weightByPurchasePct": 0.0,
                    "weightByMarketValuePct": 0.0,
                })

            accounts_summary.append({
                "id": acc_id,
                "accountNo": f"{acc['cano']}-{acc['prdt']}",
                "label": acc["label"],
                "short": acc["short"],
                "holdingCount": len(items_by_acc[acc_id]),
                "cashKrw": cash_by_acc[acc_id],
            })
            time.sleep(0.15)

        result = {
            "accounts": accounts_summary,
            "itemsByAcc": items_by_acc,
            "cashByAcc": cash_by_acc,
        }
        self._balance_cache = {"ts": now, "data": result}
        return result

    def get_account_filled_orders(self, acc_id):
        now = time.time()
        if acc_id in self._orders_cache and (now - self._orders_cache[acc_id]["ts"] < 600):
            return self._orders_cache[acc_id]["orders"]

        configs = {c["id"]: c for c in self.get_account_configs()}
        acc = configs.get(acc_id)
        if not acc or not acc.get("supportsOrders"):
            return []

        raw_rows = []
        # 1) Recent 3 months (TTTC8001R) + 2) older yearly windows (CTSC9115R, up to ~4 years)
        today = datetime.date.today()
        recent_start = today - datetime.timedelta(days=89)
        windows = [("TTTC8001R", recent_start, today)]
        w_end = recent_start - datetime.timedelta(days=1)
        for _ in range(4):
            w_start = w_end - datetime.timedelta(days=364)
            windows.append(("CTSC9115R", w_start, w_end))
            w_end = w_start - datetime.timedelta(days=1)

        def _paged_rows():
            for tr_id, s_d, e_d in windows:
                s_dt, e_dt = s_d.strftime("%Y%m%d"), e_d.strftime("%Y%m%d")
                fk, nk, cont = "", "", ""
                for _page in range(40):
                    res, resp_cont = self.request_get(
                        acc,
                        "/uapi/domestic-stock/v1/trading/inquire-daily-ccld",
                        tr_id,
                        {
                            "CANO": acc["cano"],
                            "ACNT_PRDT_CD": acc["prdt"],
                            "INQR_STRT_DT": s_dt,
                            "INQR_END_DT": e_dt,
                            "SLL_BUY_DVSN_CD": "00",
                            "INQR_DVSN": "00",
                            "PDNO": "",
                            "CCLD_DVSN": "01",
                            "ORD_GNO_BRNO": "",
                            "ODNO": "",
                            "INQR_DVSN_3": "00",
                            "INQR_DVSN_1": "",
                            "CTX_AREA_FK100": fk,
                            "CTX_AREA_NK100": nk,
                        },
                        tr_cont=cont,
                        with_headers=True,
                    )
                    for row in res.get("output1") or []:
                        yield row
                    fk = (res.get("ctx_area_fk100") or "").strip()
                    nk = (res.get("ctx_area_nk100") or "").strip()
                    time.sleep(0.25)
                    if resp_cont in ("F", "M") and (fk or nk):
                        cont = "N"
                    else:
                        break

        if True:
            res = {"output1": list(_paged_rows())}
            for r in res.get("output1") or []:
                fq = to_float(r.get("tot_ccld_qty"), 0.0)
                fa = to_float(r.get("tot_ccld_amt"), 0.0)
                if fq <= 0 or fa <= 0:
                    continue
                odt_raw = (r.get("ord_dt") or "").strip()
                if len(odt_raw) == 8:
                    odt = f"{odt_raw[:4]}-{odt_raw[4:6]}-{odt_raw[6:8]}"
                else:
                    odt = odt_raw
                otm_raw = (r.get("ord_tmd") or "090000").strip()
                if len(otm_raw) == 6:
                    otm = f"{otm_raw[:2]}:{otm_raw[2:4]}:{otm_raw[4:6]}"
                else:
                    otm = "09:00:00"
                side = "SELL" if r.get("sll_buy_dvsn_cd") == "01" else "BUY"
                avg_p = to_float(r.get("avg_prvs"), fa / fq)
                sym = (r.get("pdno") or "").strip().upper()
                name = (r.get("prdt_name") or sym).strip()
                raw_rows.append({
                    "symbol": sym,
                    "name": f"{name} ({acc['short']})",
                    "currency": "KRW",
                    "side": side,
                    "status": "FILLED",
                    "quantity": fq,
                    "price": avg_p,
                    "orderAmount": fa,
                    "orderedAt": f"{odt}T{otm}",
                    "accountTag": acc_id,
                    "accountLabel": acc["label"],
                    "execution": {
                        "filledQuantity": fq,
                        "averageFilledPrice": avg_p,
                        "filledAmount": fa,
                        "filledAt": f"{odt}T{otm}",
                        "commission": round(fa * 0.00015),
                        "tax": 0.0,
                    },
                })

        raw_rows.sort(key=lambda x: x["orderedAt"], reverse=True)
        self._orders_cache[acc_id] = {"ts": now, "orders": raw_rows}
        return raw_rows


kis_client = KisApiClient()


def is_kr_symbol(sym):
    s = (sym or "").strip().upper()
    return len(s) == 6 and s[0].isdigit()


def to_float(val, default=0.0):
    if val is None or val == "":
        return default
    try:
        if isinstance(val, str):
            val = val.replace(",", "").strip()
        return float(val)
    except (ValueError, TypeError):
        return default


_NAVER_QUOTES_LOCK = threading.Lock()
_NAVER_QUOTES_CACHE = {"ts": 0.0, "data": {}}


def fetch_naver_domestic_quotes(symbols, force_refresh=False) -> dict:
    kr_syms = sorted({(s or "").strip().upper() for s in symbols if is_kr_symbol(s)})
    if not kr_syms:
        return {}
    now = time.time()
    with _NAVER_QUOTES_LOCK:
        if (
            not force_refresh
            and (now - _NAVER_QUOTES_CACHE["ts"] < 10.0)
            and all(s in _NAVER_QUOTES_CACHE["data"] for s in kr_syms)
        ):
            return dict(_NAVER_QUOTES_CACHE["data"])

    url = "https://polling.finance.naver.com/api/realtime/domestic/stock/" + ",".join(kr_syms)
    result = {}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        for d in payload.get("datas") or []:
            sym = (d.get("itemCode") or d.get("symbolCode") or "").strip().upper()
            if not sym:
                continue
            krx_p = to_float(d.get("closePriceRaw") or d.get("closePrice"), 0.0)
            krx_chg = to_float(d.get("compareToPreviousClosePriceRaw") or d.get("compareToPreviousClosePrice"), 0.0)
            krx_rt = to_float(d.get("fluctuationsRatioRaw") or d.get("fluctuationsRatio"), 0.0)
            krx_code = str((d.get("compareToPreviousPrice") or {}).get("code") or "")
            if krx_code in ("4", "5"):
                if krx_chg > 0:
                    krx_chg = -krx_chg
                if krx_rt > 0:
                    krx_rt = -krx_rt

            ov = d.get("overMarketPriceInfo") or {}
            ov_p = to_float(ov.get("overPrice"), 0.0)
            ov_status = str(ov.get("overMarketStatus") or "").upper()
            ov_session = str(ov.get("tradingSessionType") or "").upper()
            mkt_session = str(d.get("marketSessionType") or "")
            mkt_status = str(d.get("marketStatus") or "").upper()

            use_ov = (
                ov_p > 0
                and (
                    ov_status == "OPEN"
                    or ov_session == "AFTER_MARKET"
                    or mkt_session in ("preMarket", "afterMarket")
                    or mkt_status == "CLOSE"
                )
            )
            if use_ov:
                nxt_p = ov_p
                nxt_chg = to_float(ov.get("compareToPreviousClosePrice"), 0.0)
                nxt_rt = to_float(ov.get("fluctuationsRatio"), 0.0)
                ov_code = str((ov.get("compareToPreviousPrice") or {}).get("code") or "")
                if ov_code in ("4", "5"):
                    if nxt_chg > 0:
                        nxt_chg = -nxt_chg
                    if nxt_rt > 0:
                        nxt_rt = -nxt_rt
            else:
                nxt_p = krx_p
                nxt_chg = krx_chg
                nxt_rt = krx_rt

            if krx_p > 0:
                result[sym] = {
                    "krxPrice": krx_p,
                    "krxChange": krx_chg,
                    "krxRatePct": krx_rt,
                    "nxtPrice": nxt_p if nxt_p > 0 else krx_p,
                    "nxtChange": nxt_chg if nxt_p > 0 else krx_chg,
                    "nxtRatePct": nxt_rt if nxt_p > 0 else krx_rt,
                    "hasNxt": bool(ov_p > 0),
                }
    except Exception:
        with _NAVER_QUOTES_LOCK:
            return dict(_NAVER_QUOTES_CACHE.get("data") or {})

    if result:
        with _NAVER_QUOTES_LOCK:
            merged_cache = dict(_NAVER_QUOTES_CACHE.get("data") or {})
            merged_cache.update(result)
            _NAVER_QUOTES_CACHE["ts"] = now
            _NAVER_QUOTES_CACHE["data"] = merged_cache
    return result


def _calc_krw_item_metrics(it, p, chg, rt) -> dict:
    qty = to_float(it.get("quantity"), 0.0)
    purch_amt = to_float(it.get("purchaseAmount"), 0.0)
    base_mv = to_float(it.get("marketValue"), 0.0)
    base_cost = to_float(it.get("totalCost"), 0.0)
    mv = qty * p
    cost = round(base_cost * (mv / base_mv)) if base_mv > 0 else base_cost
    mv_after = mv - cost
    pl = mv - purch_amt
    pl_after = mv_after - purch_amt
    ret_pct = (pl / purch_amt * 100.0) if purch_amt > 0 else 0.0
    ret_after_pct = (pl_after / purch_amt * 100.0) if purch_amt > 0 else 0.0
    dpl = chg * qty
    return {
        "lastPrice": p,
        "lastPriceKrw": p,
        "marketValue": mv,
        "marketValueKrw": mv,
        "marketValueAfterCost": mv_after,
        "marketValueAfterCostKrw": mv_after,
        "profitLoss": pl,
        "profitLossKrw": pl,
        "profitLossAfterCost": pl_after,
        "profitLossAfterCostKrw": pl_after,
        "returnRatePct": ret_pct,
        "returnRateAfterCostPct": ret_after_pct,
        "dailyProfitLoss": dpl,
        "dailyProfitLossKrw": dpl,
        "dailyReturnRatePct": rt,
        "totalCost": cost,
        "totalCostKrw": cost,
    }


def infer_ria_purchase_date(sym, avg_price):
    if avg_price <= 0:
        return time.strftime("%Y-%m-%d")
    try:
        candles = toss_client.get_daily_candles_extended(sym, pages=4)
    except Exception:
        candles = []
    if not candles:
        return time.strftime("%Y-%m-%d")

    # 1st priority: most recent trading day where lowPrice <= avg_price <= highPrice
    for c in candles:
        low_p = to_float(c.get("lowPrice"), 0.0)
        high_p = to_float(c.get("highPrice"), 0.0)
        if low_p <= avg_price <= high_p and low_p > 0:
            return (c.get("timestamp") or "")[:10]

    # 2nd priority: trading day across all fetched candles with closest closePrice
    best_date = (candles[-1].get("timestamp") or "")[:10]
    best_diff = float("inf")
    for c in candles:
        close_p = to_float(c.get("closePrice"), 0.0)
        if close_p > 0:
            diff = abs(close_p - avg_price)
            if diff < best_diff:
                best_diff = diff
                best_date = (c.get("timestamp") or "")[:10]
    return best_date or time.strftime("%Y-%m-%d")


def build_ria_enriched_items(ria_data, usd_krw_rate):
    items = ria_data.get("items") or []
    if not items:
        return []

    symbols = list({(it.get("symbol") or "").strip().upper() for it in items if it.get("symbol")})
    price_map = {}
    stock_info_map = toss_client.resolve_stock_info_map(symbols)

    if symbols:
        sym_str = ",".join(symbols[:200])
        try:
            p_resp = toss_client.request("/api/v1/prices", {"symbols": sym_str})
            for p in p_resp.get("result", []):
                price_map[p["symbol"].upper()] = p
        except Exception:
            pass

    enriched = []
    dirty = False
    for it in items:
        sym = (it.get("symbol") or "").strip().upper()
        if not sym:
            continue
        s_info = stock_info_map.get(sym, {})
        p_info = price_map.get(sym, {})

        curr = (
            p_info.get("currency")
            or s_info.get("currency")
            or ("KRW" if is_kr_symbol(sym) else None)
            or it.get("currency")
            or "USD"
        )
        country = "KR" if curr == "KRW" else "US"
        saved_name = (it.get("name") or "").strip()
        if not saved_name or saved_name.upper() == sym:
            name = s_info.get("name") or sym
        else:
            name = saved_name

        qty = to_float(it.get("quantity"), 0.0)
        avg_price = to_float(it.get("averagePurchasePrice"), 0.0)
        purch_amt = to_float(it.get("purchaseAmount"), qty * avg_price)
        if purch_amt <= 0 and qty > 0 and avg_price > 0:
            purch_amt = qty * avg_price
        if avg_price <= 0 and qty > 0 and purch_amt > 0:
            avg_price = purch_amt / qty

        purch_date = (it.get("purchaseDate") or "").strip()
        if not purch_date:
            purch_date = infer_ria_purchase_date(sym, avg_price)
            it["purchaseDate"] = purch_date
            it["name"] = name
            it["currency"] = curr
            dirty = True

        last_price = to_float(p_info.get("lastPrice"), avg_price)
        val_amt = qty * last_price

        if curr == "KRW":
            comm = round(val_amt * 0.00015)
            tax = round(val_amt * 0.0015)
        else:
            comm = round(val_amt * 0.001, 2)
            tax = 0.0
        total_cost = comm + tax
        val_after = val_amt - total_cost

        pl_val = val_amt - purch_amt
        pl_after_val = val_after - purch_amt
        pl_rate_pct = (pl_val / purch_amt * 100.0) if purch_amt > 0 else 0.0
        pl_rate_after_pct = (pl_after_val / purch_amt * 100.0) if purch_amt > 0 else 0.0

        fx_mult = usd_krw_rate if curr == "USD" else 1.0

        dpl_per_share = to_float(p_info.get("change"), 0.0)
        dpl_rate_pct = to_float(p_info.get("changeRate"), 0.0)
        if abs(dpl_rate_pct) <= 1.0 and abs(dpl_rate_pct) > 0:
            dpl_rate_pct = dpl_rate_pct * 100.0
        if dpl_rate_pct == 0.0 and dpl_per_share != 0.0 and last_price > 0:
            base_p = to_float(p_info.get("basePrice"), last_price - dpl_per_share)
            if base_p > 0:
                dpl_rate_pct = (dpl_per_share / base_p) * 100.0
        dpl_val = dpl_per_share * qty
        dpl_val_krw = dpl_val * fx_mult

        enriched.append({
            "symbol": sym,
            "name": name,
            "accountTag": "RIA",
            "accountLabel": "RIA 계좌",
            "purchaseDate": purch_date,
            "lots": it.get("lots"),
            "marketCountry": country,
            "currency": curr,
            "quantity": qty,
            "lastPrice": last_price,
            "averagePurchasePrice": avg_price,
            "lastPriceKrw": last_price * fx_mult,
            "averagePurchasePriceKrw": avg_price * fx_mult,
            "purchaseAmount": purch_amt,
            "marketValue": val_amt,
            "marketValueAfterCost": val_after,
            "profitLoss": pl_val,
            "profitLossAfterCost": pl_after_val,
            "returnRatePct": pl_rate_pct,
            "returnRateAfterCostPct": pl_rate_after_pct,
            "dailyProfitLoss": dpl_val,
            "dailyReturnRatePct": dpl_rate_pct,
            "commission": comm,
            "tax": tax,
            "totalCost": total_cost,
            "purchaseAmountKrw": purch_amt * fx_mult,
            "marketValueKrw": val_amt * fx_mult,
            "marketValueAfterCostKrw": val_after * fx_mult,
            "profitLossKrw": pl_val * fx_mult,
            "profitLossAfterCostKrw": pl_after_val * fx_mult,
            "dailyProfitLossKrw": dpl_val_krw,
            "totalCostKrw": total_cost * fx_mult,
            "weightByPurchasePct": 0.0,
            "weightByMarketValuePct": 0.0,
        })

    if dirty:
        try:
            save_ria_holdings(ria_data)
        except Exception:
            pass
    return enriched


def _fmt_qty_label(q: float) -> str:
    if abs(q - round(q)) < 1e-6:
        return f"{int(round(q)):,}주"
    return f"{q:,.4f}".rstrip("0").rstrip(".") + "주"


ALL_ACCOUNT_IDS = ["BROKERAGE", "RIA", "KIS_1", "KIS_2", "KIS_3", "KIS_4"]

OVERSEAS_ETF_KEYWORDS = (
    "미국",
    "나스닥",
    "s&p",
    "다우존스",
    "필라델피아",
    "러셀",
    "글로벌",
    "선진국",
    "신흥국",
    "유럽",
    "유로",
    "일본",
    "니케이",
    "차이나",
    "중국",
    "항셍",
    "csi",
    "과창판",
    "인도",
    "니프티",
    "베트남",
    "대만",
    "브라질",
    "라틴",
    "월드",
    "msci",
    "acwi",
    "soxx",
    "qqq",
    "schd",
    "ndx",
    "spx",
    "빅테크",
    "매그니피센트",
    "테크top",
    "fang",
    "테슬라",
    "엔비디아",
    "애플",
    "마이크로소프트",
    "구글",
    "아마존",
    "버크셔",
)


def is_domestic_overseas_etf(name: str, symbol: str = "", currency: str = "KRW") -> bool:
    if (currency or "KRW").upper() != "KRW":
        return False
    nm = (name or "").lower()
    if not nm:
        return False
    return any(kw in nm for kw in OVERSEAS_ETF_KEYWORDS)


def parse_scope_set(account_scope: str) -> set:
    if not account_scope or account_scope.strip().upper() == "ALL":
        return set(ALL_ACCOUNT_IDS)
    parts = [p.strip().upper() for p in account_scope.split(",") if p.strip()]
    selected = set()
    for p in parts:
        if p == "ALL":
            selected.update(ALL_ACCOUNT_IDS)
        elif p == "KIS_ALL":
            selected.update(["KIS_1", "KIS_2", "KIS_3", "KIS_4"])
        elif p in ALL_ACCOUNT_IDS:
            selected.add(p)
    return selected if selected else set(ALL_ACCOUNT_IDS)


def _short_acct_label(item: dict) -> str:
    if item.get("shortLabel"):
        return item["shortLabel"]
    tag = item.get("accountTag", "")
    return {
        "BROKERAGE": "토스종합",
        "RIA": "토스RIA",
        "KIS_1": "한투연금",
        "KIS_2": "한투ISA",
        "KIS_3": "한투IRP",
        "KIS_4": "한투위탁",
    }.get(tag, item.get("accountLabel") or "계좌")


def merge_same_symbol_items(items_list: list) -> list:
    groups = {}
    ordered_syms = []

    for it in items_list:
        sym = (it.get("symbol") or "").upper()
        if not sym:
            continue
        if sym not in groups:
            groups[sym] = []
            ordered_syms.append(sym)
        groups[sym].append(dict(it))

    merged_result = []
    for sym in ordered_syms:
        grp = groups[sym]
        if len(grp) == 1:
            merged_result.append(grp[0])
            continue

        base = grp[0]
        tot_qty = sum(to_float(x.get("quantity"), 0.0) for x in grp)
        tot_purch = sum(to_float(x.get("purchaseAmount"), 0.0) for x in grp)
        tot_mv = sum(to_float(x.get("marketValue"), 0.0) for x in grp)
        tot_mv_after = sum(to_float(x.get("marketValueAfterCost"), 0.0) for x in grp)
        tot_pl = sum(to_float(x.get("profitLoss"), 0.0) for x in grp)
        tot_pl_after = sum(to_float(x.get("profitLossAfterCost"), 0.0) for x in grp)

        tot_purch_krw = sum(to_float(x.get("purchaseAmountKrw"), 0.0) for x in grp)
        tot_mv_krw = sum(to_float(x.get("marketValueKrw"), 0.0) for x in grp)
        tot_mv_after_krw = sum(to_float(x.get("marketValueAfterCostKrw"), 0.0) for x in grp)
        tot_pl_krw = sum(to_float(x.get("profitLossKrw"), 0.0) for x in grp)
        tot_pl_after_krw = sum(to_float(x.get("profitLossAfterCostKrw"), 0.0) for x in grp)

        avg_price = (tot_purch / tot_qty) if tot_qty > 0 else to_float(base.get("averagePurchasePrice"), 0.0)
        avg_price_krw = (tot_purch_krw / tot_qty) if tot_qty > 0 else to_float(base.get("averagePurchasePriceKrw"), 0.0)

        rate_pct = (tot_pl / tot_purch * 100.0) if tot_purch > 0 else 0.0
        rate_after_pct = (tot_pl_after / tot_purch * 100.0) if tot_purch > 0 else 0.0

        # Scale daily profit/loss if a reference item has daily P/L
        ref_dpl_item = next(
            (x for x in grp if abs(to_float(x.get("dailyProfitLoss"), 0.0)) > 0 and to_float(x.get("quantity"), 0.0) > 0),
            None,
        )
        if ref_dpl_item:
            ref_q = to_float(ref_dpl_item.get("quantity"), 1.0)
            scale_dpl = tot_qty / ref_q
            tot_dpl = to_float(ref_dpl_item.get("dailyProfitLoss"), 0.0) * scale_dpl
            tot_dpl_krw = to_float(ref_dpl_item.get("dailyProfitLossKrw"), 0.0) * scale_dpl
            dpl_rate = to_float(ref_dpl_item.get("dailyReturnRatePct"), 0.0)
        else:
            tot_dpl = sum(to_float(x.get("dailyProfitLoss"), 0.0) for x in grp)
            tot_dpl_krw = sum(to_float(x.get("dailyProfitLossKrw"), 0.0) for x in grp)
            dpl_rate = to_float(base.get("dailyReturnRatePct"), 0.0)

        comm = sum(to_float(x.get("commission"), 0.0) for x in grp)
        tax = sum(to_float(x.get("tax"), 0.0) for x in grp)
        tot_cost = sum(to_float(x.get("totalCost"), 0.0) for x in grp)
        tot_cost_krw = sum(to_float(x.get("totalCostKrw"), 0.0) for x in grp)

        short_names = [_short_acct_label(x) for x in grp]
        breakdown_str = " + ".join(
            f"{_short_acct_label(x)} {_fmt_qty_label(to_float(x.get('quantity'), 0.0))}" for x in grp
        )

        merged_result.append({
            **base,
            "accountTag": "COMBINED",
            "accountLabel": "+".join(short_names) + " 합산",
            "quantity": tot_qty,
            "quantityBreakdown": breakdown_str,
            "averagePurchasePrice": avg_price,
            "averagePurchasePriceKrw": avg_price_krw,
            "purchaseAmount": tot_purch,
            "marketValue": tot_mv,
            "marketValueAfterCost": tot_mv_after,
            "profitLoss": tot_pl,
            "profitLossAfterCost": tot_pl_after,
            "returnRatePct": rate_pct,
            "returnRateAfterCostPct": rate_after_pct,
            "dailyProfitLoss": tot_dpl,
            "dailyProfitLossKrw": tot_dpl_krw,
            "dailyReturnRatePct": dpl_rate,
            "commission": comm,
            "tax": tax,
            "totalCost": tot_cost,
            "purchaseAmountKrw": tot_purch_krw,
            "marketValueKrw": tot_mv_krw,
            "marketValueAfterCostKrw": tot_mv_after_krw,
            "profitLossKrw": tot_pl_krw,
            "profitLossAfterCostKrw": tot_pl_after_krw,
            "totalCostKrw": tot_cost_krw,
        })

    return merged_result


def build_dashboard_data(account_scope="ALL", force_accounts=False, use_nxt=True):
    accounts = toss_client.get_accounts(force_refresh=force_accounts)
    if not accounts:
        return {"accounts": [], "error": "연동된 토스증권 계좌가 없습니다."}

    selected_account = accounts[0]
    seq = selected_account["accountSeq"]

    with ThreadPoolExecutor(max_workers=5) as executor:
        f_holdings = executor.submit(toss_client.request, "/api/v1/holdings", None, seq)
        f_fx = executor.submit(
            toss_client.request,
            "/api/v1/exchange-rate",
            {"baseCurrency": "USD", "quoteCurrency": "KRW"},
        )
        f_bp_krw = executor.submit(
            toss_client.request, "/api/v1/buying-power", {"currency": "KRW"}, seq
        )
        f_bp_usd = executor.submit(
            toss_client.request, "/api/v1/buying-power", {"currency": "USD"}, seq
        )
        f_kis = executor.submit(kis_client.fetch_all_accounts_data, force_accounts)

        holdings_res = f_holdings.result().get("result", {})
        try:
            fx_res = f_fx.result().get("result", {})
        except Exception:
            fx_res = {"rate": "1350.0", "midRate": "1350.0", "rateChangeType": "EQUAL"}

        try:
            bp_krw_res = f_bp_krw.result().get("result", {})
        except Exception:
            bp_krw_res = {"cashBuyingPower": "0"}

        try:
            bp_usd_res = f_bp_usd.result().get("result", {})
        except Exception:
            bp_usd_res = {"cashBuyingPower": "0"}

        try:
            kis_data = f_kis.result()
        except Exception:
            kis_data = {"accounts": [], "itemsByAcc": {}, "cashByAcc": {}}

    usd_krw_rate = to_float(fx_res.get("rate"), 1350.0)
    brokerage_cash_krw = to_float(bp_krw_res.get("cashBuyingPower"), 0.0)
    brokerage_cash_usd = to_float(bp_usd_res.get("cashBuyingPower"), 0.0)

    raw_items = holdings_res.get("items") or []
    brokerage_items = []
    for item in raw_items:
        curr = item.get("currency", "KRW")
        fx_mult = usd_krw_rate if curr == "USD" else 1.0

        qty = to_float(item.get("quantity"))
        last_price = to_float(item.get("lastPrice"))
        avg_price = to_float(item.get("averagePurchasePrice"))

        imv = item.get("marketValue") or {}
        ipl = item.get("profitLoss") or {}
        idpl = item.get("dailyProfitLoss") or {}
        icost = item.get("cost") or {}

        purch_amt = to_float(imv.get("purchaseAmount"))
        val_amt = to_float(imv.get("amount"))
        val_after = to_float(imv.get("amountAfterCost"))

        pl_val = to_float(ipl.get("amount"))
        pl_after_val = to_float(ipl.get("amountAfterCost"))
        pl_rate_pct = to_float(ipl.get("rate")) * 100.0
        pl_rate_after_pct = to_float(ipl.get("rateAfterCost")) * 100.0

        dpl_val = to_float(idpl.get("amount"))
        # Toss API의 dailyProfitLoss.rate는 (당일손익 / 매수원금) 비율이므로,
        # 실제 주가 당일 등락률은 (당일손익 / 전일종가 기준 평가금액)으로 산출해야 정확함
        prev_val_amt = val_amt - dpl_val
        if prev_val_amt > 0 and abs(dpl_val) > 1e-9:
            dpl_rate_pct = (dpl_val / prev_val_amt) * 100.0
        else:
            dpl_rate_pct = 0.0

        comm = to_float(icost.get("commission"))
        tax = to_float(icost.get("tax"))
        total_item_cost = comm + tax

        brokerage_items.append({
            "symbol": item.get("symbol"),
            "name": item.get("name"),
            "accountTag": "BROKERAGE",
            "accountLabel": "토스 종합매매",
            "shortLabel": "토스종합",
            "marketCountry": item.get("marketCountry"),
            "currency": curr,
            "quantity": qty,
            "lastPrice": last_price,
            "averagePurchasePrice": avg_price,
            "lastPriceKrw": last_price * fx_mult,
            "averagePurchasePriceKrw": avg_price * fx_mult,
            "purchaseAmount": purch_amt,
            "marketValue": val_amt,
            "marketValueAfterCost": val_after,
            "profitLoss": pl_val,
            "profitLossAfterCost": pl_after_val,
            "returnRatePct": pl_rate_pct,
            "returnRateAfterCostPct": pl_rate_after_pct,
            "dailyProfitLoss": dpl_val,
            "dailyReturnRatePct": dpl_rate_pct,
            "commission": comm,
            "tax": tax,
            "totalCost": total_item_cost,
            "purchaseAmountKrw": purch_amt * fx_mult,
            "marketValueKrw": val_amt * fx_mult,
            "marketValueAfterCostKrw": val_after * fx_mult,
            "profitLossKrw": pl_val * fx_mult,
            "profitLossAfterCostKrw": pl_after_val * fx_mult,
            "dailyProfitLossKrw": dpl_val * fx_mult,
            "totalCostKrw": total_item_cost * fx_mult,
            "weightByPurchasePct": 0.0,
            "weightByMarketValuePct": 0.0,
        })

    ria_data = load_ria_holdings()
    ria_items = build_ria_enriched_items(ria_data, usd_krw_rate)
    ria_cash_krw = to_float(ria_data.get("cashKrw"), 0.0)
    ria_cash_usd = to_float(ria_data.get("cashUsd"), 0.0)

    kis_items_by_acc = kis_data.get("itemsByAcc") or {}
    kis_cash_by_acc = kis_data.get("cashByAcc") or {}
    kis_1_items = kis_items_by_acc.get("KIS_1") or []
    kis_2_items = kis_items_by_acc.get("KIS_2") or []
    kis_3_items = kis_items_by_acc.get("KIS_3") or []
    kis_4_items = kis_items_by_acc.get("KIS_4") or []
    kis_all_raw_items = kis_1_items + kis_2_items + kis_3_items + kis_4_items
    kis_all_cash_krw = sum(to_float(v, 0.0) for v in kis_cash_by_acc.values())

    # 모든 계좌(토스 종합, RIA, 한투)의 개별 종목 및 ETF에 대해 최근 거래일 일봉 종가 기준 당일 등락률/손익 정밀 보정
    all_raw_items = brokerage_items + ria_items + kis_all_raw_items
    sym_price_hint = {}
    for it in all_raw_items:
        s = (it.get("symbol") or "").strip().upper()
        lp = to_float(it.get("lastPrice"), 0.0)
        if s and lp > 0:
            sym_price_hint[s] = lp

    def _fetch_sym_dpl_candles(sym):
        lp = sym_price_hint.get(sym, 0.0)
        candles = []
        try:
            candles = toss_client.get_daily_candles_extended(sym, pages=1, force_refresh=False)
            if candles and lp > 0:
                c0 = to_float(candles[0].get("closePrice"), 0.0)
                if c0 > 0 and abs(c0 - lp) / lp > 0.001:
                    with toss_client._candles_lock:
                        cached_ts = (toss_client._candles_cache.get(sym) or {}).get("ts", 0)
                    if time.time() - cached_ts > 300:
                        candles = toss_client.get_daily_candles_extended(sym, pages=1, force_refresh=True)
        except Exception:
            pass
        if not candles:
            disk_cache_file = BASE_DIR / "candles_cache.json"
            if disk_cache_file.exists():
                try:
                    cached_data = json.loads(disk_cache_file.read_text(encoding="utf-8"))
                    candles = (cached_data.get(sym) or {}).get("candles", [])
                except Exception:
                    pass
        return sym, candles

    unique_syms = list(dict.fromkeys((it.get("symbol") or "").strip().upper() for it in all_raw_items if (it.get("symbol") or "").strip()))
    candles_by_sym = {}
    if unique_syms:
        with ThreadPoolExecutor(max_workers=4) as c_exec:
            for sym, c_list in c_exec.map(_fetch_sym_dpl_candles, unique_syms):
                if c_list:
                    candles_by_sym[sym] = c_list

    # 동일 심볼 간 이미 유효한 당일 등락률이 있는 경우 공유 맵 구성
    sym_dpl_fallback = {}
    for it in all_raw_items:
        s = (it.get("symbol") or "").strip().upper()
        r_pct = to_float(it.get("dailyReturnRatePct"), 0.0)
        q = to_float(it.get("quantity"), 0.0)
        dpl_amt = to_float(it.get("dailyProfitLoss"), 0.0)
        if s and abs(r_pct) > 1e-6 and q > 0:
            sym_dpl_fallback[s] = (r_pct, dpl_amt / q)

    for it in all_raw_items:
        sym = (it.get("symbol") or "").strip().upper()
        if not sym:
            continue
        qty = to_float(it.get("quantity"), 0.0)
        fx_mult = usd_krw_rate if it.get("currency") == "USD" else 1.0
        last_p = to_float(it.get("lastPrice"), 0.0)
        candles = candles_by_sym.get(sym) or []
        applied_candle = False
        if len(candles) >= 2:
            c0 = to_float(candles[0].get("closePrice"), 0.0)
            c1 = to_float(candles[1].get("closePrice"), 0.0)
            if c0 > 0 and c1 > 0:
                # 장 마감/휴장일(현재가 == 최근 일봉 종가)이거나 당일 등락률이 0인 경우 공식 일봉 종가(c0 vs c1) 기준으로 일관 산출
                if abs(to_float(it.get("dailyReturnRatePct"), 0.0)) < 1e-6 or (last_p > 0 and abs(last_p - c0) / c0 < 0.001):
                    cur_p = last_p if last_p > 0 else c0
                    dpl_per_share = cur_p - c1
                    dpl_rate_pct = (dpl_per_share / c1) * 100.0
                    it["dailyReturnRatePct"] = dpl_rate_pct
                    it["dailyProfitLoss"] = dpl_per_share * qty
                    it["dailyProfitLossKrw"] = it["dailyProfitLoss"] * fx_mult
                    applied_candle = True
        if not applied_candle and abs(to_float(it.get("dailyReturnRatePct"), 0.0)) < 1e-6 and sym in sym_dpl_fallback:
            r_pct, dpl_ps = sym_dpl_fallback[sym]
            it["dailyReturnRatePct"] = r_pct
            it["dailyProfitLoss"] = dpl_ps * qty
            it["dailyProfitLossKrw"] = it["dailyProfitLoss"] * fx_mult

    # 국내 종목/ETF에 대해 KRX 정규장 시세와 NXT 대체거래소 시세를 조회하여 선택 모드(use_nxt) 반영
    naver_quotes = fetch_naver_domestic_quotes(unique_syms, force_refresh=force_accounts)
    for it in all_raw_items:
        sym = (it.get("symbol") or "").strip().upper()
        if it.get("currency") == "KRW" and sym in naver_quotes:
            nq = naver_quotes[sym]
            sel_p = nq["nxtPrice"] if use_nxt else nq["krxPrice"]
            sel_chg = nq["nxtChange"] if use_nxt else nq["krxChange"]
            sel_rt = nq["nxtRatePct"] if use_nxt else nq["krxRatePct"]
            it.update(_calc_krw_item_metrics(it, sel_p, sel_chg, sel_rt))

    merged_all_items = merge_same_symbol_items(brokerage_items + ria_items + kis_all_raw_items)
    merged_kis_all_items = merge_same_symbol_items(kis_all_raw_items)

    selected_set = parse_scope_set(account_scope)
    raw_selected_items = []
    cash_krw = 0.0
    cash_usd = 0.0

    if "BROKERAGE" in selected_set:
        raw_selected_items.extend(brokerage_items)
        cash_krw += brokerage_cash_krw
        cash_usd += brokerage_cash_usd
    if "RIA" in selected_set:
        raw_selected_items.extend(ria_items)
        cash_krw += ria_cash_krw
        cash_usd += ria_cash_usd
    for k_id in ("KIS_1", "KIS_2", "KIS_3", "KIS_4"):
        if k_id in selected_set:
            raw_selected_items.extend(kis_items_by_acc.get(k_id) or [])
            cash_krw += to_float(kis_cash_by_acc.get(k_id), 0.0)

    if len(selected_set) > 1:
        active_items = merge_same_symbol_items(raw_selected_items)
    else:
        active_items = raw_selected_items

    krw_items = [i for i in active_items if i["currency"] == "KRW"]
    usd_items = [i for i in active_items if i["currency"] == "USD"]

    krw_purchase = sum(i["purchaseAmount"] for i in krw_items)
    krw_mv = sum(i["marketValue"] for i in krw_items)
    krw_mv_after = sum(i["marketValueAfterCost"] for i in krw_items)
    krw_pl = sum(i["profitLoss"] for i in krw_items)
    krw_pl_after = sum(i["profitLossAfterCost"] for i in krw_items)
    krw_dpl = sum(i["dailyProfitLoss"] for i in krw_items)
    krw_rate = (krw_pl / krw_purchase * 100.0) if krw_purchase > 0 else 0.0
    krw_rate_after = (krw_pl_after / krw_purchase * 100.0) if krw_purchase > 0 else 0.0

    usd_purchase = sum(i["purchaseAmount"] for i in usd_items)
    usd_mv = sum(i["marketValue"] for i in usd_items)
    usd_mv_after = sum(i["marketValueAfterCost"] for i in usd_items)
    usd_pl = sum(i["profitLoss"] for i in usd_items)
    usd_pl_after = sum(i["profitLossAfterCost"] for i in usd_items)
    usd_dpl = sum(i["dailyProfitLoss"] for i in usd_items)
    usd_rate = (usd_pl / usd_purchase * 100.0) if usd_purchase > 0 else 0.0
    usd_rate_after = (usd_pl_after / usd_purchase * 100.0) if usd_purchase > 0 else 0.0

    usd_purchase_krw = usd_purchase * usd_krw_rate
    usd_mv_krw = usd_mv * usd_krw_rate
    usd_mv_after_krw = usd_mv_after * usd_krw_rate
    usd_pl_krw = usd_pl * usd_krw_rate
    usd_pl_after_krw = usd_pl_after * usd_krw_rate
    usd_dpl_krw = usd_dpl * usd_krw_rate
    cash_usd_krw = cash_usd * usd_krw_rate

    total_purchase_krw = krw_purchase + usd_purchase_krw
    total_mv_krw = krw_mv + usd_mv_krw
    total_mv_after_krw = krw_mv_after + usd_mv_after_krw
    total_pl_krw = krw_pl + usd_pl_krw
    total_pl_after_krw = krw_pl_after + usd_pl_after_krw
    total_dpl_krw = krw_dpl + usd_dpl_krw
    total_cost_krw = (krw_mv - krw_mv_after) + (usd_mv_krw - usd_mv_after_krw)

    total_return_pct = (
        (total_pl_krw / total_purchase_krw * 100.0) if total_purchase_krw > 0 else 0.0
    )
    total_return_after_pct = (
        (total_pl_after_krw / total_purchase_krw * 100.0) if total_purchase_krw > 0 else 0.0
    )

    pl_obj = holdings_res.get("profitLoss") or {}
    dpl_obj = holdings_res.get("dailyProfitLoss") or {}
    raw_brok_sdk_rate = to_float(pl_obj.get("rate"))
    raw_brok_sdk_rate_after = to_float(pl_obj.get("rateAfterCost"))

    brok_mv_krw = sum(i["marketValueKrw"] for i in brokerage_items)
    brok_mv_after_krw = sum(i["marketValueAfterCostKrw"] for i in brokerage_items)
    brok_purchase_krw = sum(i["purchaseAmountKrw"] for i in brokerage_items)

    # Derive brokerage internal KRW cost basis implied by Toss official SDK rate (reflecting historical FX)
    if brok_mv_krw > 0 and (1.0 + raw_brok_sdk_rate) > 0:
        brok_sdk_purchase_krw = brok_mv_krw / (1.0 + raw_brok_sdk_rate)
    else:
        brok_sdk_purchase_krw = brok_purchase_krw

    if brok_mv_after_krw > 0 and (1.0 + raw_brok_sdk_rate_after) > 0:
        brok_sdk_purchase_after_krw = brok_mv_after_krw / (1.0 + raw_brok_sdk_rate_after)
    else:
        brok_sdk_purchase_after_krw = brok_purchase_krw

    ria_purchase_krw = sum(i["purchaseAmountKrw"] for i in ria_items)
    ria_mv_krw = sum(i["marketValueKrw"] for i in ria_items)
    ria_mv_after_krw = sum(i["marketValueAfterCostKrw"] for i in ria_items)

    kis_purchase_krw = sum(i["purchaseAmountKrw"] for i in kis_all_raw_items)
    kis_mv_krw = sum(i["marketValueKrw"] for i in kis_all_raw_items)
    kis_mv_after_krw = sum(i["marketValueAfterCostKrw"] for i in kis_all_raw_items)

    if selected_set == {"BROKERAGE"}:
        sdk_rate_pct = raw_brok_sdk_rate * 100.0
        sdk_rate_after_pct = raw_brok_sdk_rate_after * 100.0
    elif "BROKERAGE" not in selected_set:
        sdk_rate_pct = total_return_pct
        sdk_rate_after_pct = total_return_after_pct
    else:
        # Combine Toss official brokerage basis + any other selected accounts (RIA / KIS)
        other_purch_krw = (ria_purchase_krw if "RIA" in selected_set else 0.0) + sum(
            sum(i["purchaseAmountKrw"] for i in (kis_items_by_acc.get(k) or []))
            for k in ("KIS_1", "KIS_2", "KIS_3", "KIS_4")
            if k in selected_set
        )
        other_mv_krw = (ria_mv_krw if "RIA" in selected_set else 0.0) + sum(
            sum(i["marketValueKrw"] for i in (kis_items_by_acc.get(k) or []))
            for k in ("KIS_1", "KIS_2", "KIS_3", "KIS_4")
            if k in selected_set
        )
        other_mv_after_krw = (ria_mv_after_krw if "RIA" in selected_set else 0.0) + sum(
            sum(i["marketValueAfterCostKrw"] for i in (kis_items_by_acc.get(k) or []))
            for k in ("KIS_1", "KIS_2", "KIS_3", "KIS_4")
            if k in selected_set
        )
        comb_sdk_purch = brok_sdk_purchase_krw + other_purch_krw
        comb_sdk_purch_after = brok_sdk_purchase_after_krw + other_purch_krw
        comb_mv = brok_mv_krw + other_mv_krw
        comb_mv_after = brok_mv_after_krw + other_mv_after_krw
        sdk_rate_pct = (
            ((comb_mv - comb_sdk_purch) / comb_sdk_purch * 100.0) if comb_sdk_purch > 0 else 0.0
        )
        sdk_rate_after_pct = (
            ((comb_mv_after - comb_sdk_purch_after) / comb_sdk_purch_after * 100.0)
            if comb_sdk_purch_after > 0
            else 0.0
        )

    sdk_daily_rate_pct = (
        (total_dpl_krw / (total_mv_krw - total_dpl_krw) * 100.0)
        if (total_mv_krw - total_dpl_krw) > 0
        else (to_float(dpl_obj.get("rate")) * 100.0 if account_scope == "BROKERAGE" else 0.0)
    )

    total_cash_krw = cash_krw + cash_usd_krw
    total_asset_krw = total_mv_krw + total_cash_krw

    for it in active_items:
        it["isOverseasEtf"] = is_domestic_overseas_etf(
            it.get("name", ""), it.get("symbol", ""), it.get("currency", "KRW")
        )
        sym = (it.get("symbol") or "").strip().upper()
        if it.get("currency") == "KRW" and sym in naver_quotes:
            nq = naver_quotes[sym]
            it["krxMetrics"] = _calc_krw_item_metrics(it, nq["krxPrice"], nq["krxChange"], nq["krxRatePct"])
            it["nxtMetrics"] = _calc_krw_item_metrics(it, nq["nxtPrice"], nq["nxtChange"], nq["nxtRatePct"])
            it["hasNxt"] = nq["hasNxt"]
        it["weightByPurchasePct"] = (
            (it["purchaseAmountKrw"] / total_purchase_krw * 100.0) if total_purchase_krw > 0 else 0.0
        )
        it["weightByMarketValuePct"] = (
            (it["marketValueKrw"] / total_mv_krw * 100.0) if total_mv_krw > 0 else 0.0
        )

    def _build_mode_summary(mode_key: str) -> dict:
        m_krw_mv = sum(
            to_float((i.get(mode_key) or i).get("marketValue"), 0.0) for i in krw_items
        )
        m_krw_mv_after = sum(
            to_float((i.get(mode_key) or i).get("marketValueAfterCost"), 0.0) for i in krw_items
        )
        m_krw_pl = m_krw_mv - krw_purchase
        m_krw_pl_after = m_krw_mv_after - krw_purchase
        m_krw_dpl = sum(
            to_float((i.get(mode_key) or i).get("dailyProfitLoss"), 0.0) for i in krw_items
        )
        m_krw_rate = (m_krw_pl / krw_purchase * 100.0) if krw_purchase > 0 else 0.0
        m_krw_rate_after = (m_krw_pl_after / krw_purchase * 100.0) if krw_purchase > 0 else 0.0

        m_tot_mv_krw = m_krw_mv + usd_mv_krw
        m_tot_mv_after_krw = m_krw_mv_after + usd_mv_after_krw
        m_tot_pl_krw = m_krw_pl + usd_pl_krw
        m_tot_pl_after_krw = m_krw_pl_after + usd_pl_after_krw
        m_tot_dpl_krw = m_krw_dpl + usd_dpl_krw
        m_tot_cost_krw = (m_krw_mv - m_krw_mv_after) + (usd_mv_krw - usd_mv_after_krw)
        m_tot_ret_pct = (m_tot_pl_krw / total_purchase_krw * 100.0) if total_purchase_krw > 0 else 0.0
        m_tot_ret_after_pct = (m_tot_pl_after_krw / total_purchase_krw * 100.0) if total_purchase_krw > 0 else 0.0
        m_daily_rate_pct = (
            (m_tot_dpl_krw / (m_tot_mv_krw - m_tot_dpl_krw) * 100.0)
            if (m_tot_mv_krw - m_tot_dpl_krw) > 0
            else 0.0
        )
        return {
            "totalKrw": {
                "purchaseAmount": total_purchase_krw,
                "marketValue": m_tot_mv_krw,
                "marketValueAfterCost": m_tot_mv_after_krw,
                "profitLoss": m_tot_pl_krw,
                "profitLossAfterCost": m_tot_pl_after_krw,
                "totalCost": m_tot_cost_krw,
                "returnRatePct": m_tot_ret_pct,
                "returnRateAfterCostPct": m_tot_ret_after_pct,
                "sdkReturnRatePct": m_tot_ret_pct if "BROKERAGE" not in selected_set else sdk_rate_pct,
                "sdkReturnRateAfterCostPct": m_tot_ret_after_pct if "BROKERAGE" not in selected_set else sdk_rate_after_pct,
                "dailyProfitLoss": m_tot_dpl_krw,
                "dailyReturnRatePct": m_daily_rate_pct,
                "cashBuyingPower": total_cash_krw,
                "totalAsset": m_tot_mv_krw + total_cash_krw,
            },
            "krwMarket": {
                "purchaseAmount": krw_purchase,
                "marketValue": m_krw_mv,
                "marketValueAfterCost": m_krw_mv_after,
                "profitLoss": m_krw_pl,
                "profitLossAfterCost": m_krw_pl_after,
                "totalCost": m_krw_mv - m_krw_mv_after,
                "returnRatePct": m_krw_rate,
                "returnRateAfterCostPct": m_krw_rate_after,
                "dailyProfitLoss": m_krw_dpl,
                "cashBuyingPower": cash_krw,
            },
        }

    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "useNxt": use_nxt,
        "modeSummaries": {
            "nxtOn": _build_mode_summary("nxtMetrics"),
            "nxtOff": _build_mode_summary("krxMetrics"),
        },
        "accountScope": account_scope,
        "capitalSummary": get_capital_summary(),
        "accounts": accounts,
        "selectedAccount": selected_account,
        "kisAccounts": kis_data.get("accounts") or [],
        "kisItemsByAcc": kis_items_by_acc,
        "counts": {
            "all": len(merged_all_items),
            "brokerage": len(brokerage_items),
            "ria": len(ria_items),
            "kisAll": len(merged_kis_all_items),
            "kis1": len(kis_1_items),
            "kis2": len(kis_2_items),
            "kis3": len(kis_3_items),
            "kis4": len(kis_4_items),
        },
        "brokerageItems": brokerage_items,
        "riaConfig": {
            "cashKrw": ria_cash_krw,
            "cashUsd": ria_cash_usd,
            "items": ria_items,
            "purchases": ria_data.get("purchases") or [],
            "purchasesSummary": summarize_ria_purchases(ria_data.get("purchases") or [], usd_krw_rate),
            "sales": ria_data.get("sales") or [],
            "salesSummary": summarize_ria_sales(ria_data.get("sales") or []),
        },
        "exchangeRate": {
            "baseCurrency": fx_res.get("baseCurrency", "USD"),
            "quoteCurrency": fx_res.get("quoteCurrency", "KRW"),
            "rate": usd_krw_rate,
            "midRate": to_float(fx_res.get("midRate"), usd_krw_rate),
            "rateChangeType": fx_res.get("rateChangeType", "EQUAL"),
            "validFrom": fx_res.get("validFrom"),
            "validUntil": fx_res.get("validUntil"),
        },
        "totalKrw": {
            "purchaseAmount": total_purchase_krw,
            "marketValue": total_mv_krw,
            "marketValueAfterCost": total_mv_after_krw,
            "profitLoss": total_pl_krw,
            "profitLossAfterCost": total_pl_after_krw,
            "totalCost": total_cost_krw,
            "returnRatePct": total_return_pct,
            "returnRateAfterCostPct": total_return_after_pct,
            "sdkReturnRatePct": sdk_rate_pct,
            "sdkReturnRateAfterCostPct": sdk_rate_after_pct,
            "dailyProfitLoss": total_dpl_krw,
            "dailyReturnRatePct": sdk_daily_rate_pct,
            "cashBuyingPower": total_cash_krw,
            "totalAsset": total_asset_krw,
        },
        "krwMarket": {
            "purchaseAmount": krw_purchase,
            "marketValue": krw_mv,
            "marketValueAfterCost": krw_mv_after,
            "profitLoss": krw_pl,
            "profitLossAfterCost": krw_pl_after,
            "totalCost": krw_mv - krw_mv_after,
            "returnRatePct": krw_rate,
            "returnRateAfterCostPct": krw_rate_after,
            "dailyProfitLoss": krw_dpl,
            "cashBuyingPower": cash_krw,
        },
        "usdMarket": {
            "purchaseAmount": usd_purchase,
            "marketValue": usd_mv,
            "marketValueAfterCost": usd_mv_after,
            "profitLoss": usd_pl,
            "profitLossAfterCost": usd_pl_after,
            "totalCost": usd_mv - usd_mv_after,
            "returnRatePct": usd_rate,
            "returnRateAfterCostPct": usd_rate_after,
            "dailyProfitLoss": usd_dpl,
            "cashBuyingPower": cash_usd,
            "purchaseAmountKrw": usd_purchase_krw,
            "marketValueKrw": usd_mv_krw,
            "marketValueAfterCostKrw": usd_mv_after_krw,
            "profitLossKrw": usd_pl_krw,
            "profitLossAfterCostKrw": usd_pl_after_krw,
            "dailyProfitLossKrw": usd_dpl_krw,
            "cashBuyingPowerKrw": cash_usd_krw,
        },
        "items": active_items,
    }


def _prepare_order_reconstructed_account(held_items: list, filled_orders_desc: list):
    orders_asc = list(reversed(filled_orders_desc))
    held_map = {it["symbol"]: it for it in held_items}
    sym_orders = {}
    sym_currency = {}
    for it in held_items:
        sym_currency[it["symbol"]] = it["currency"]

    for o in orders_asc:
        sym = (o.get("symbol") or "").upper()
        if not sym:
            continue
        sym_currency[sym] = o.get("currency") or ("KRW" if is_kr_symbol(sym) else "USD")
        sym_orders.setdefault(sym, []).append(o)

    init_qty = {}
    init_cost = {}
    qty_scale = {}
    cost_scale = {}
    active_symbols = set()

    candidate_syms = set(held_map.keys()) | set(sym_orders.keys())
    for sym in candidate_syms:
        olist = sym_orders.get(sym, [])
        b_q = sum(to_float((o.get("execution") or {}).get("filledQuantity")) for o in olist if o.get("side") == "BUY")
        b_amt = sum(to_float((o.get("execution") or {}).get("filledAmount")) for o in olist if o.get("side") == "BUY")
        s_q = sum(to_float((o.get("execution") or {}).get("filledQuantity")) for o in olist if o.get("side") == "SELL")
        cur_it = held_map.get(sym)
        cur_q = cur_it["quantity"] if cur_it else 0.0
        cur_cost = cur_it["purchaseAmount"] if cur_it else 0.0

        if cur_q <= 1e-6 and s_q <= 1e-6:
            continue

        active_symbols.add(sym)
        scale = 1.0
        c_scale = 1.0
        net_q = b_q - s_q
        if cur_q > 0 and net_q > cur_q and s_q == 0 and b_q > 0:
            scale = cur_q / b_q
            if b_amt > 0 and cur_cost > 0:
                c_scale = cur_cost / b_amt
            iq = 0.0
        else:
            iq = max(0.0, cur_q - net_q)

        qty_scale[sym] = scale
        cost_scale[sym] = c_scale
        init_qty[sym] = iq

        if cur_q > 0 and iq > 0:
            q = iq
            c_coeff = 1.0
            c_const = 0.0
            for o in olist:
                ex = o.get("execution") or {}
                fq = to_float(ex.get("filledQuantity")) * scale
                fa = to_float(ex.get("filledAmount")) * c_scale
                if o.get("side") == "BUY":
                    q += fq
                    c_const += fa
                else:
                    if q > 0:
                        ratio = max(0.0, (q - fq) / q)
                        c_coeff *= ratio
                        c_const *= ratio
                        q = max(0.0, q - fq)
            ic = (cur_cost - c_const) / c_coeff if c_coeff > 1e-6 else (iq * cur_it["averagePurchasePrice"])
            if ic <= 0:
                ic = iq * cur_it["averagePurchasePrice"]
            init_cost[sym] = ic
        else:
            init_cost[sym] = 0.0
            if iq > 0:
                synth = [o for o in olist if o.get("synthetic") and o.get("side") == "SELL"]
                synth_q = sum(to_float((o.get("execution") or {}).get("filledQuantity")) for o in synth)
                synth_c = sum(to_float(o.get("costNative")) for o in synth)
                if synth_q > 0 and synth_c > 0:
                    init_cost[sym] = iq * (synth_c / synth_q)

    return {
        "held_map": held_map,
        "sym_orders": sym_orders,
        "sym_currency": sym_currency,
        "init_qty": init_qty,
        "init_cost": init_cost,
        "qty_scale": qty_scale,
        "cost_scale": cost_scale,
        "active_symbols": active_symbols,
    }


def build_returns_history(account_scope="ALL", pages=4, force_refresh=False):
    dash = None
    if not force_refresh:
        with _DASHBOARD_CACHE_LOCK:
            cached_dash = _DASHBOARD_CACHE.get(("ALL", True)) or _DASHBOARD_CACHE.get(("ALL", False))
            if cached_dash and (time.time() - cached_dash[0] < DASHBOARD_CACHE_TTL_SEC):
                dash = cached_dash[1]
    if dash is None:
        dash = build_dashboard_data(account_scope="ALL", force_accounts=force_refresh)
    brok_held_items = dash.get("brokerageItems") or []
    ria_held_items = (dash.get("riaConfig") or {}).get("items") or []
    kis_items_by_acc = dash.get("kisItemsByAcc") or {}
    usd_krw_rate = to_float(dash.get("exchangeRate", {}).get("rate"), 1350.0)
    seq = (dash.get("selectedAccount") or {}).get("accountSeq", 1)

    selected_set = parse_scope_set(account_scope)
    include_brok = "BROKERAGE" in selected_set
    include_ria = "RIA" in selected_set
    include_kis_1 = "KIS_1" in selected_set
    include_kis_2 = "KIS_2" in selected_set
    include_kis_3 = "KIS_3" in selected_set
    include_kis_4 = "KIS_4" in selected_set

    # Accounts reconstructed via order execution history (Toss Brokerage, KIS_1, KIS_2, KIS_4)
    order_reconstructed_accounts = []
    if include_brok and brok_held_items:
        brok_orders = list(toss_client.get_all_filled_orders(seq))
        brok_orders.extend(build_transfer_sell_orders(load_ria_holdings().get("sales") or []))
        brok_orders.sort(
            key=lambda x: ((x.get("execution") or {}).get("filledAt") or x.get("orderedAt") or "")[:10],
            reverse=True,
        )
        order_reconstructed_accounts.append(
            _prepare_order_reconstructed_account(brok_held_items, brok_orders)
        )
    if include_kis_1:
        k1_items = kis_items_by_acc.get("KIS_1") or []
        k1_orders = kis_client.get_account_filled_orders("KIS_1")
        if k1_items or k1_orders:
            order_reconstructed_accounts.append(
                _prepare_order_reconstructed_account(k1_items, k1_orders)
            )
    if include_kis_2:
        k2_items = kis_items_by_acc.get("KIS_2") or []
        k2_orders = kis_client.get_account_filled_orders("KIS_2")
        if k2_items or k2_orders:
            order_reconstructed_accounts.append(
                _prepare_order_reconstructed_account(k2_items, k2_orders)
            )
    if include_kis_4:
        k4_items = kis_items_by_acc.get("KIS_4") or []
        k4_orders = kis_client.get_account_filled_orders("KIS_4")
        if k4_items or k4_orders:
            order_reconstructed_accounts.append(
                _prepare_order_reconstructed_account(k4_items, k4_orders)
            )

    # Accounts reconstructed via purchaseDate activation (Toss RIA, KIS_3 IRP)
    date_activated_items = []
    if include_ria:
        date_activated_items.extend(ria_held_items)
    if include_kis_3:
        date_activated_items.extend(kis_items_by_acc.get("KIS_3") or [])

    # Expand multi-lot holdings (same symbol bought on several dates) into one pseudo-item per lot
    expanded_items = []
    for dit in date_activated_items:
        lots = dit.get("lots") or []
        if not lots:
            expanded_items.append(dit)
            continue
        for lot in lots:
            lq = to_float(lot.get("quantity"), 0.0)
            lp = to_float(lot.get("price"), 0.0)
            if lq <= 0:
                continue
            sub = dict(dit)
            sub["quantity"] = lq
            sub["averagePurchasePrice"] = lp
            sub["purchaseAmount"] = lq * lp
            sub["purchaseDate"] = (lot.get("date") or dit.get("purchaseDate") or "").strip()
            expanded_items.append(sub)
    date_activated_items = expanded_items

    all_needed_symbols = set()
    sym_currency = {}
    for acc_state in order_reconstructed_accounts:
        all_needed_symbols.update(acc_state["active_symbols"])
        sym_currency.update(acc_state["sym_currency"])
    for dit in date_activated_items:
        if dit.get("symbol"):
            all_needed_symbols.add(dit["symbol"])
            sym_currency[dit["symbol"]] = dit.get("currency", "KRW")

    all_needed_symbols = list(all_needed_symbols)
    if not all_needed_symbols:
        return {"daily": [], "monthly": [], "yearly": [], "totalPurchaseKrw": 0}

    symbol_date_price = {}
    all_dates_set = set()

    def fetch_sym_candles(sym):
        c_list = toss_client.get_daily_candles_extended(sym, pages=pages)
        date_map = {}
        for c in c_list:
            ts = c.get("timestamp") or ""
            d_str = ts[:10]
            if d_str:
                date_map[d_str] = to_float(c.get("closePrice"), 0.0)
        return sym, date_map

    with ThreadPoolExecutor(max_workers=2) as ex:
        for sym, d_map in ex.map(fetch_sym_candles, all_needed_symbols):
            symbol_date_price[sym] = d_map
            all_dates_set.update(d_map.keys())

    sorted_dates = sorted(all_dates_set)
    if not sorted_dates:
        return {"daily": [], "monthly": [], "yearly": [], "totalPurchaseKrw": 0}

    earliest_chart_date = sorted_dates[0]
    latest_chart_date = sorted_dates[-1]

    # Live price map from currently held items for final-date exact alignment
    live_price_map = {}
    for acc_state in order_reconstructed_accounts:
        for sym, it in acc_state["held_map"].items():
            if to_float(it.get("lastPrice"), 0.0) > 0:
                live_price_map[sym] = to_float(it.get("lastPrice"), 0.0)
    for dit in date_activated_items:
        if dit.get("symbol") and to_float(dit.get("lastPrice"), 0.0) > 0:
            live_price_map[dit["symbol"]] = to_float(dit.get("lastPrice"), 0.0)

    # Initialize state per order-reconstructed account
    for acc_state in order_reconstructed_accounts:
        cur_qty = {sym: acc_state["init_qty"].get(sym, 0.0) for sym in acc_state["active_symbols"]}
        cur_cost = {sym: acc_state["init_cost"].get(sym, 0.0) for sym in acc_state["active_symbols"]}
        orders_by_date = {}
        for sym in acc_state["active_symbols"]:
            scale = acc_state["qty_scale"].get(sym, 1.0)
            c_scale = acc_state.get("cost_scale", {}).get(sym, 1.0)
            for o in acc_state["sym_orders"].get(sym, []):
                ex = o.get("execution") or {}
                odt = (ex.get("filledAt") or o.get("orderedAt") or "")[:10]
                if not odt:
                    continue
                if odt < earliest_chart_date:
                    fq = to_float(ex.get("filledQuantity")) * scale
                    fa = to_float(ex.get("filledAmount")) * c_scale
                    if o.get("side") == "BUY":
                        cur_qty[sym] += fq
                        cur_cost[sym] += fa
                    else:
                        q_prev = cur_qty[sym]
                        if q_prev > 0:
                            ratio = max(0.0, (q_prev - fq) / q_prev)
                            cur_cost[sym] *= ratio
                            cur_qty[sym] = max(0.0, q_prev - fq)
                else:
                    orders_by_date.setdefault(odt, []).append((sym, o, scale, c_scale))
        acc_state["cur_qty"] = cur_qty
        acc_state["cur_cost"] = cur_cost
        acc_state["orders_by_date"] = orders_by_date

    # Track last known price per symbol
    last_known_price = {}
    for sym in all_needed_symbols:
        d_map = symbol_date_price.get(sym, {})
        if d_map:
            earliest_sym_date = min(d_map.keys())
            last_known_price[sym] = d_map[earliest_sym_date]
        else:
            last_known_price[sym] = 0.0

    daily_series = []
    prev_pl = None
    prev_rate = None
    prev_mv = None

    for d_str in sorted_dates:
        # Apply orders on d_str for each order-reconstructed account
        for acc_state in order_reconstructed_accounts:
            cur_qty = acc_state["cur_qty"]
            cur_cost = acc_state["cur_cost"]
            for sym, o, scale, c_scale in acc_state["orders_by_date"].get(d_str, []):
                ex = o.get("execution") or {}
                fq = to_float(ex.get("filledQuantity")) * scale
                fa = to_float(ex.get("filledAmount")) * c_scale
                if o.get("side") == "BUY":
                    cur_qty[sym] = cur_qty.get(sym, 0.0) + fq
                    cur_cost[sym] = cur_cost.get(sym, 0.0) + fa
                else:
                    q_prev = cur_qty.get(sym, 0.0)
                    if q_prev > 0:
                        ratio = max(0.0, (q_prev - fq) / q_prev)
                        cur_cost[sym] = cur_cost.get(sym, 0.0) * ratio
                        cur_qty[sym] = max(0.0, q_prev - fq)

        # Update prices for d_str
        for sym in all_needed_symbols:
            d_map = symbol_date_price.get(sym, {})
            if d_str in d_map and d_map[d_str] > 0:
                last_known_price[sym] = d_map[d_str]
            if d_str == latest_chart_date and sym in live_price_map:
                last_known_price[sym] = live_price_map[sym]

        day_purchase_krw = 0.0
        day_mv_krw = 0.0
        day_krw_mv = 0.0
        day_usd_mv_krw = 0.0

        # Sum active positions across order-reconstructed accounts
        for acc_state in order_reconstructed_accounts:
            cur_qty = acc_state["cur_qty"]
            cur_cost = acc_state["cur_cost"]
            for sym in acc_state["active_symbols"]:
                q = cur_qty.get(sym, 0.0)
                c = cur_cost.get(sym, 0.0)
                if q <= 1e-5 or c <= 1e-2:
                    continue
                curr = acc_state["sym_currency"].get(sym, "KRW")
                fx_mult = usd_krw_rate if curr == "USD" else 1.0
                price = last_known_price.get(sym, 0.0)
                if price <= 0 and c > 0:
                    price = c / q
                p_krw = c * fx_mult
                v_krw = q * price * fx_mult
                day_purchase_krw += p_krw
                day_mv_krw += v_krw
                if curr == "USD":
                    day_usd_mv_krw += v_krw
                else:
                    day_krw_mv += v_krw

        # Sum active date-activated positions (RIA & KIS_3 IRP) whose purchaseDate <= d_str
        for dit in date_activated_items:
            p_date = dit.get("purchaseDate") or earliest_chart_date
            if d_str < p_date:
                continue
            sym = dit["symbol"]
            curr = dit["currency"]
            fx_mult = usd_krw_rate if curr == "USD" else 1.0
            price = last_known_price.get(sym, dit["lastPrice"])
            if price <= 0:
                price = dit["averagePurchasePrice"]
            p_krw = dit["purchaseAmount"] * fx_mult
            v_krw = dit["quantity"] * price * fx_mult
            day_purchase_krw += p_krw
            day_mv_krw += v_krw
            if curr == "USD":
                day_usd_mv_krw += v_krw
            else:
                day_krw_mv += v_krw

        if day_purchase_krw <= 0:
            continue

        pl_krw = day_mv_krw - day_purchase_krw
        rate_pct = (pl_krw / day_purchase_krw * 100.0) if day_purchase_krw > 0 else 0.0
        # Pure investment profit change excluding newly added/withdrawn principal (first period uses 0원 principal baseline)
        period_pl = (pl_krw - prev_pl) if prev_pl is not None else pl_krw
        period_rate_diff = (rate_pct - prev_rate) if prev_rate is not None else rate_pct
        # 구간 등락률(%): 직전 구간 평가금액(prev_mv) 대비 당기 순수 손익 증감률 (첫 구간은 원금 대비 수익률)
        period_change_pct = (
            (period_pl / prev_mv * 100.0) if (prev_mv is not None and prev_mv > 0) else rate_pct
        )

        daily_series.append({
            "period": d_str,
            "purchaseAmountKrw": round(day_purchase_krw),
            "marketValueKrw": round(day_mv_krw),
            "krwMarketValue": round(day_krw_mv),
            "usdMarketValueKrw": round(day_usd_mv_krw),
            "profitLossKrw": round(pl_krw),
            "returnRatePct": round(rate_pct, 2),
            "periodProfitChangeKrw": round(period_pl),
            "periodRateDiffPct": round(period_rate_diff, 2),
            "periodReturnPct": round(period_change_pct, 2),
        })
        prev_pl = pl_krw
        prev_rate = rate_pct
        prev_mv = day_mv_krw

    # Aggregate into monthly (last trading day of each YYYY-MM)
    monthly_map = {}
    for row in daily_series:
        ym = row["period"][:7]
        monthly_map[ym] = row

    monthly_series = []
    prev_m_pl = None
    prev_m_rate = None
    prev_m_mv = None
    for ym in sorted(monthly_map.keys()):
        snap = dict(monthly_map[ym])
        snap["period"] = ym
        pl_krw = snap["profitLossKrw"]
        mv_krw = snap["marketValueKrw"]
        rate_pct = snap["returnRatePct"]
        m_pl_diff = round(pl_krw - prev_m_pl) if prev_m_pl is not None else round(pl_krw)
        snap["periodProfitChangeKrw"] = m_pl_diff
        snap["periodRateDiffPct"] = round(rate_pct - prev_m_rate, 2) if prev_m_rate is not None else round(rate_pct, 2)
        snap["periodReturnPct"] = (
            round(m_pl_diff / prev_m_mv * 100.0, 2)
            if (prev_m_mv is not None and prev_m_mv > 0)
            else round(rate_pct, 2)
        )
        monthly_series.append(snap)
        prev_m_pl = pl_krw
        prev_m_rate = rate_pct
        prev_m_mv = mv_krw

    # Aggregate into yearly (last trading day of each YYYY)
    yearly_map = {}
    for row in daily_series:
        yr = row["period"][:4]
        yearly_map[yr] = row

    yearly_series = []
    prev_y_pl = None
    prev_y_rate = None
    prev_y_mv = None
    for yr in sorted(yearly_map.keys()):
        snap = dict(yearly_map[yr])
        snap["period"] = f"{yr}년"
        pl_krw = snap["profitLossKrw"]
        mv_krw = snap["marketValueKrw"]
        rate_pct = snap["returnRatePct"]
        y_pl_diff = round(pl_krw - prev_y_pl) if prev_y_pl is not None else round(pl_krw)
        snap["periodProfitChangeKrw"] = y_pl_diff
        snap["periodRateDiffPct"] = round(rate_pct - prev_y_rate, 2) if prev_y_rate is not None else round(rate_pct, 2)
        snap["periodReturnPct"] = (
            round(y_pl_diff / prev_y_mv * 100.0, 2)
            if (prev_y_mv is not None and prev_y_mv > 0)
            else round(rate_pct, 2)
        )
        yearly_series.append(snap)
        prev_y_pl = pl_krw
        prev_y_rate = rate_pct
        prev_y_mv = mv_krw

    return {
        "totalPurchaseKrw": daily_series[-1]["purchaseAmountKrw"] if daily_series else 0,
        "daily": daily_series,
        "monthly": monthly_series,
        "yearly": yearly_series,
    }


ALLOWED_STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/mobile": ("mobile.html", "text/html; charset=utf-8"),
    "/m": ("mobile.html", "text/html; charset=utf-8"),
    "/mobile.html": ("mobile.html", "text/html; charset=utf-8"),
    "/manifest.json": ("manifest.json", "application/manifest+json; charset=utf-8"),
    "/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/icon-maskable-192.png": ("icon-maskable-192.png", "image/png"),
    "/icon-maskable-512.png": ("icon-maskable-512.png", "image/png"),
    "/apple-touch-icon.png": ("icon-192.png", "image/png"),
    "/favicon.ico": ("icon-192.png", "image/png"),
    "/chart.umd.min.js": ("chart.umd.min.js", "application/javascript; charset=utf-8"),
}

PUBLIC_PWA_FILES = {
    "/manifest.json",
    "/sw.js",
    "/icon-192.png",
    "/icon-512.png",
    "/icon-maskable-192.png",
    "/icon-maskable-512.png",
    "/apple-touch-icon.png",
    "/favicon.ico",
    "/chart.umd.min.js",
}

_RATE_LIMIT_LOCK = threading.Lock()
_IP_REQUEST_LOG = {}
_LAST_FORCE_REFRESH_TS = {"dashboard": 0.0, "history": 0.0}
RATE_LIMIT_WINDOW_SEC = 10.0
RATE_LIMIT_MAX_REQ = 60
FORCE_REFRESH_COOLDOWN_SEC = 2.5
MAX_POST_BODY_BYTES = 64 * 1024


class AppHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def log_message(self, format, *args):
        pass

    def list_directory(self, path):
        self._send_json({"error": "디렉터리 조회가 금지되어 있습니다."}, status=403)
        return None

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-XSS-Protection", "1; mode=block")
        super().end_headers()

    def _check_security(self) -> bool:
        client_ip = (self.client_address[0] if self.client_address else "") or ""
        now = time.time()

        # 1. IP별 Rate Limit 검사 (DoS / 무차별 대입 방어)
        with _RATE_LIMIT_LOCK:
            history = _IP_REQUEST_LOG.get(client_ip, [])
            history = [t for t in history if now - t < RATE_LIMIT_WINDOW_SEC]
            if len(history) >= RATE_LIMIT_MAX_REQ:
                _IP_REQUEST_LOG[client_ip] = history
                self._send_json(
                    {"error": "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요."},
                    status=429,
                )
                return False
            history.append(now)
            _IP_REQUEST_LOG[client_ip] = history

        # 2. 비밀번호 인증 및 마스터키 복호화 검사
        _, raw_map = _read_raw_env_lines()
        has_pw_config = bool(
            raw_map.get("DASHBOARD_PASSWORD_HASH") or raw_map.get("DASHBOARD_PASSWORD")
        )
        is_local = client_ip in ("127.0.0.1", "::1", "localhost")

        if has_pw_config or not is_local:
            if not has_pw_config:
                self._send_json(
                    {"error": "외부 접속이 차단되었습니다."},
                    status=403,
                )
                return False
            auth_header = self.headers.get("Authorization") or ""
            authorized = False
            if auth_header.startswith("Basic "):
                env_mtime = ENV_FILE.stat().st_mtime if ENV_FILE.exists() else 0.0
                auth_digest = hmac.new(
                    _AUTH_CACHE_KEY, auth_header.encode("utf-8"), hashlib.sha256
                ).digest()
                with _CRYPTO_LOCK:
                    cached_set = _AUTH_VERIFIED_TOKENS.get(env_mtime)
                    if cached_set and auth_digest in cached_set and _UNLOCKED_MASTER_PW:
                        authorized = True
                if not authorized:
                    try:
                        decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                        user_in, pw_in = decoded.split(":", 1)
                        user_hash = raw_map.get("DASHBOARD_USER_HASH")
                        user_plain = raw_map.get("DASHBOARD_USER")
                        user_ok = True
                        if user_hash:
                            user_ok = verify_password_hash(user_in, user_hash)
                        elif user_plain:
                            user_ok = hmac.compare_digest(user_in, user_plain)
                        if user_ok and unlock_with_password(pw_in):
                            authorized = True
                            with _CRYPTO_LOCK:
                                _AUTH_VERIFIED_TOKENS.clear()
                                _AUTH_VERIFIED_TOKENS[env_mtime] = {auth_digest}
                    except Exception:
                        authorized = False
            if not authorized:
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Integrated Stock Portfolio"')
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write("인증이 필요합니다.".encode("utf-8"))
                return False

        return True

    def _allow_force_refresh(self, key: str, requested_force: bool) -> bool:
        if not requested_force:
            return False
        now = time.time()
        with _RATE_LIMIT_LOCK:
            last_ts = _LAST_FORCE_REFRESH_TS.get(key, 0.0)
            if now - last_ts < FORCE_REFRESH_COOLDOWN_SEC:
                return False
            _LAST_FORCE_REFRESH_TS[key] = now
            return True

    def _serve_whitelisted_static(self, path: str):
        if path not in ALLOWED_STATIC_FILES:
            self._send_json({"error": "접근이 허용되지 않은 경로입니다."}, status=403)
            return
        filename, content_type = ALLOWED_STATIC_FILES[path]
        target_path = (STATIC_DIR / filename).resolve()
        if not str(target_path).startswith(str(STATIC_DIR.resolve())) or not target_path.is_file():
            self._send_json({"error": "파일을 찾을 수 없습니다."}, status=404)
            return
        raw = target_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if filename == "sw.js" or filename == "manifest.json" or filename.endswith(".html") or filename.endswith(".js") or filename.endswith(".css"):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
            if filename == "sw.js":
                self.send_header("Service-Worker-Allowed", "/")
        elif filename.endswith(".png") or filename.endswith(".ico"):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "public, max-age=86400")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_json(self, data, status=200):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        # Public PWA metadata/icons: serve without Basic Auth for Chrome / Google WebAPK service
        if path in PUBLIC_PWA_FILES:
            self._serve_whitelisted_static(path)
            return

        if not self._check_security():
            return

        def qval(key, default=None):
            vals = qs.get(key)
            return vals[0] if vals else default

        try:
            if path == "/api/dashboard":
                scope = qval("scope", "ALL")
                force = self._allow_force_refresh("dashboard", qval("refresh") == "1")
                use_nxt = qval("nxt", "1") != "0"
                cache_key = (scope, use_nxt)
                if not force:
                    with _DASHBOARD_CACHE_LOCK:
                        cached = _DASHBOARD_CACHE.get(cache_key)
                        if cached and (time.time() - cached[0] < DASHBOARD_CACHE_TTL_SEC):
                            self._send_json(cached[1])
                            return
                data = build_dashboard_data(account_scope=scope, force_accounts=force, use_nxt=use_nxt)
                if not data.get("error"):
                    with _DASHBOARD_CACHE_LOCK:
                        _DASHBOARD_CACHE[cache_key] = (time.time(), data)
                self._send_json(data)
                return

            if path == "/api/returns-history":
                scope = qval("scope", "ALL")
                pages = min(max(int(qval("pages", "4")), 1), 10)
                force = self._allow_force_refresh("history", qval("refresh") == "1")
                h_key = (scope, pages)
                if not force:
                    with _DASHBOARD_CACHE_LOCK:
                        h_cached = _HISTORY_CACHE.get(h_key)
                        if h_cached and (time.time() - h_cached[0] < HISTORY_CACHE_TTL_SEC):
                            self._send_json(h_cached[1])
                            return
                data = build_returns_history(account_scope=scope, pages=pages, force_refresh=force)
                if not data.get("error"):
                    with _DASHBOARD_CACHE_LOCK:
                        _HISTORY_CACHE[h_key] = (time.time(), data)
                self._send_json(data)
                return

            if path == "/api/stock-search":
                q = qval("q", "")
                results = toss_client.search_stocks(q)
                self._send_json({"results": results})
                return

            if path == "/api/ria-holdings":
                self._send_json(load_ria_holdings())
                return

            if path == "/api/capital":
                self._send_json(get_capital_summary())
                return

            if path == "/api/dividends":
                raw_syms = qval("symbols", "")
                force = qval("refresh") == "1"
                pairs = []
                if raw_syms:
                    for part in raw_syms.split(","):
                        part = part.strip()
                        if not part:
                            continue
                        if ":" in part:
                            s, c = part.split(":", 1)
                            pairs.append((s.strip().upper(), c.strip().upper()))
                        else:
                            pairs.append((part.upper(), "KRW" if is_kr_symbol(part) else "USD"))
                self._send_json(load_dividend_config(symbol_currency_pairs=pairs, force_refresh=force))
                return

            if path == "/api/orders":
                accounts = toss_client.get_accounts()
                seq = qval("accountSeq") or (accounts[0]["accountSeq"] if accounts else 1)
                status = qval("status", "CLOSED")
                symbol = qval("symbol")
                from_date = qval("from")
                to_date = qval("to")
                cursor = qval("cursor")
                limit = qval("limit", "100")

                if status == "CLOSED" and not cursor and not from_date and not to_date:
                    raw_toss_orders = toss_client.get_all_closed_orders(seq)
                    orders_list = [dict(o) for o in raw_toss_orders]
                    order_res = {"orders": orders_list, "hasNext": False, "nextCursor": None}
                else:
                    resp = toss_client.request(
                        "/api/v1/orders",
                        query={
                            "status": status,
                            "from": from_date,
                            "to": to_date,
                            "cursor": cursor,
                            "limit": limit,
                        },
                        account_seq=seq,
                    )
                    order_res = resp.get("result", {})
                    orders_list = [dict(o) for o in (order_res.get("orders") or [])]

                if orders_list:
                    order_syms = [o.get("symbol") for o in orders_list if o.get("symbol")]
                    info_map = toss_client.resolve_stock_info_map(order_syms)
                    for o in orders_list:
                        osym = (o.get("symbol") or "").upper()
                        o["name"] = info_map.get(osym, {}).get("name") or o.get("name") or osym

                if status == "CLOSED":
                    kis_orders = [
                        dict(ko)
                        for ko in (
                            kis_client.get_account_filled_orders("KIS_1")
                            + kis_client.get_account_filled_orders("KIS_2")
                            + kis_client.get_account_filled_orders("KIS_4")
                        )
                    ]
                    orders_list = orders_list + kis_orders

                if symbol:
                    q_low = symbol.strip().lower()
                    exact_sym = qval("exactSymbol") == "1"
                    if exact_sym:
                        orders_list = [
                            o
                            for o in orders_list
                            if (o.get("symbol") or "").lower() == q_low
                        ]
                    else:
                        orders_list = [
                            o
                            for o in orders_list
                            if q_low in (o.get("symbol") or "").lower()
                            or q_low in (o.get("name") or "").lower()
                        ]

                orders_list.sort(
                    key=lambda x: ((x.get("execution") or {}).get("filledAt") or x.get("orderedAt") or ""),
                    reverse=True,
                )
                order_res["orders"] = orders_list

                self._send_json(order_res)
                return

            if path == "/api/candles":
                symbol = qval("symbol")
                interval = qval("interval", "1d")
                count = qval("count", "90")
                if not symbol:
                    self._send_json({"error": "symbol 파라미터가 필요합니다."}, status=400)
                    return
                resp = toss_client.request(
                    "/api/v1/candles",
                    query={
                        "symbol": symbol,
                        "interval": interval,
                        "count": count,
                        "adjusted": "true",
                    },
                )
                self._send_json(resp.get("result", {}))
                return

            self._serve_whitelisted_static(path or "/")
            return

        except Exception as e:
            self._send_json({"error": str(e)}, status=500)

    def do_POST(self):
        if not self._check_security():
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > MAX_POST_BODY_BYTES:
                self._send_json({"error": "요청 본문이 너무 큽니다."}, status=413)
                return
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

            if path == "/api/ria-holdings":
                ria = load_ria_holdings()
                action = body.get("action", "upsert_item")

                if action == "upsert_purchase":
                    pid = (body.get("id") or "").strip()
                    sym = (body.get("symbol") or "").strip().upper()
                    raw_name = (body.get("name") or "").strip()
                    s_info = toss_client.resolve_stock_info_map([sym]).get(sym, {}) if sym else {}
                    if not raw_name or raw_name.upper() == sym:
                        name = s_info.get("name") or sym
                    else:
                        name = raw_name
                    curr = (
                        s_info.get("currency")
                        or ("KRW" if is_kr_symbol(sym) else None)
                        or body.get("currency")
                        or "USD"
                    )
                    qty = to_float(body.get("quantity"), 0.0)
                    price = to_float(body.get("price"), 0.0)
                    purch_amt = to_float(body.get("purchaseAmount"), 0.0)
                    bought_at = (body.get("boughtAt") or body.get("purchaseDate") or "").strip()

                    if not sym or qty <= 0:
                        self._send_json({"error": "종목코드 및 수량(0보다 큰 수)을 입력해 주세요."}, status=400)
                        return

                    if purch_amt > 0 and price <= 0:
                        price = purch_amt / qty
                    elif price > 0 and purch_amt <= 0:
                        purch_amt = qty * price

                    if not bought_at:
                        bought_at = datetime.now().strftime("%Y-%m-%d")

                    purchases = ria.get("purchases", [])
                    if not pid:
                        pid = f"ria_buy_{sym}_{datetime.now().strftime('%Y%m%d%H%M%S')}_{len(purchases)+1}"

                    found_idx = next((i for i, p in enumerate(purchases) if p.get("id") == pid), None)
                    p_obj = {
                        "id": pid,
                        "symbol": sym,
                        "name": name,
                        "currency": curr,
                        "boughtAt": bought_at,
                        "quantity": qty,
                        "price": price,
                        "purchaseAmount": purch_amt,
                    }
                    if found_idx is not None:
                        purchases[found_idx] = p_obj
                    else:
                        purchases.append(p_obj)

                    ria["purchases"] = purchases
                    ria["items"] = recompute_ria_items(ria["purchases"], ria.get("sales", []))
                    save_ria_holdings(ria)
                    self._send_json({"ok": True, "ria": ria})
                    return

                if action == "delete_purchase":
                    pid = (body.get("id") or "").strip()
                    ria["purchases"] = [p for p in ria.get("purchases", []) if p.get("id") != pid]
                    ria["items"] = recompute_ria_items(ria["purchases"], ria.get("sales", []))
                    save_ria_holdings(ria)
                    self._send_json({"ok": True, "ria": ria})
                    return

                if action == "upsert_item":
                    sym = (body.get("symbol") or "").strip().upper()
                    raw_name = (body.get("name") or "").strip()
                    s_info = toss_client.resolve_stock_info_map([sym]).get(sym, {}) if sym else {}
                    if not raw_name or raw_name.upper() == sym:
                        name = s_info.get("name") or sym
                    else:
                        name = raw_name
                    curr = (
                        s_info.get("currency")
                        or ("KRW" if is_kr_symbol(sym) else None)
                        or body.get("currency")
                        or "USD"
                    )
                    qty = to_float(body.get("quantity"), 0.0)
                    avg_price = to_float(body.get("averagePurchasePrice"), 0.0)
                    purch_amt = to_float(body.get("purchaseAmount"), 0.0)
                    purch_date = (body.get("purchaseDate") or "").strip()

                    if not sym or qty <= 0:
                        self._send_json({"error": "종목코드와 보유수량(0보다 큰 값)을 입력해 주세요."}, status=400)
                        return

                    if purch_amt > 0 and avg_price <= 0:
                        avg_price = purch_amt / qty
                    elif avg_price > 0 and purch_amt <= 0:
                        purch_amt = qty * avg_price

                    if not purch_date:
                        existing = next((i for i in ria["items"] if i.get("symbol", "").upper() == sym), None)
                        if existing and existing.get("purchaseDate") and abs(to_float(existing.get("averagePurchasePrice")) - avg_price) < 0.01:
                            purch_date = existing.get("purchaseDate")
                        else:
                            purch_date = infer_ria_purchase_date(sym, avg_price)

                    items = [i for i in ria["items"] if i.get("symbol", "").upper() != sym]
                    items.append({
                        "symbol": sym,
                        "name": name,
                        "currency": curr,
                        "quantity": qty,
                        "averagePurchasePrice": avg_price,
                        "purchaseAmount": purch_amt,
                        "purchaseDate": purch_date,
                    })
                    ria["items"] = items
                    save_ria_holdings(ria)
                    self._send_json({"ok": True, "ria": ria})
                    return

                if action == "delete_item":
                    sym = (body.get("symbol") or "").strip().upper()
                    ria["items"] = [i for i in ria["items"] if i.get("symbol", "").upper() != sym]
                    save_ria_holdings(ria)
                    self._send_json({"ok": True, "ria": ria})
                    return

                if action == "upsert_sale":
                    sym = (body.get("symbol") or "").strip().upper()
                    qty = to_float(body.get("quantity"), 0.0)
                    if not sym or qty <= 0:
                        self._send_json({"error": "종목코드와 매도수량(0보다 큰 값)을 입력해 주세요."}, status=400)
                        return
                    s_info = toss_client.resolve_stock_info_map([sym]).get(sym, {})
                    curr = (body.get("currency") or s_info.get("currency") or ("KRW" if is_kr_symbol(sym) else "USD")).upper()
                    name = (body.get("name") or "").strip() or s_info.get("name") or sym
                    sell_krw = to_float(body.get("sellAmountKrw"), 0.0)
                    buy_krw = to_float(body.get("purchaseAmountKrw"), 0.0)
                    comm = to_float(body.get("commissionKrw"), 0.0)
                    tax = to_float(body.get("taxKrw"), 0.0)
                    sell_usd = to_float(body.get("sellAmountUsd"), 0.0)
                    buy_usd = to_float(body.get("purchaseAmountUsd"), 0.0)
                    sale_id = (body.get("id") or "").strip() or f"ria_sale_{sym.lower()}_{int(time.time() * 1000)}"
                    sale = {
                        "id": sale_id,
                        "symbol": sym,
                        "name": name,
                        "currency": curr,
                        "soldAt": (body.get("soldAt") or "").strip(),
                        "quantity": qty,
                        "sellPriceUsd": (sell_usd / qty) if sell_usd > 0 else 0.0,
                        "sellPriceKrw": sell_krw / qty,
                        "buyPriceKrw": buy_krw / qty,
                        "sellAmountUsd": sell_usd,
                        "sellAmountKrw": sell_krw,
                        "purchaseAmountKrw": buy_krw,
                        "purchaseAmountUsd": buy_usd,
                        "commissionKrw": comm,
                        "taxKrw": tax,
                        "grossProfitKrw": sell_krw - buy_krw,
                        "finalProfitKrw": sell_krw - buy_krw - comm - tax,
                    }
                    sales = [x for x in (ria.get("sales") or []) if x.get("id") != sale_id]
                    sales.append(sale)
                    sales.sort(key=lambda x: x.get("soldAt") or "")
                    ria["sales"] = sales
                    if ria.get("purchases"):
                        ria["items"] = recompute_ria_items(ria["purchases"], ria["sales"])
                    save_ria_holdings(ria)
                    self._send_json({"ok": True, "ria": ria})
                    return

                if action == "delete_sale":
                    sale_id = (body.get("id") or "").strip()
                    ria["sales"] = [x for x in (ria.get("sales") or []) if x.get("id") != sale_id]
                    if ria.get("purchases"):
                        ria["items"] = recompute_ria_items(ria["purchases"], ria["sales"])
                    save_ria_holdings(ria)
                    self._send_json({"ok": True, "ria": ria})
                    return

                if action == "update_cash":
                    ria["cashKrw"] = to_float(body.get("cashKrw"), 0.0)
                    ria["cashUsd"] = to_float(body.get("cashUsd"), 0.0)
                    save_ria_holdings(ria)
                    self._send_json({"ok": True, "ria": ria})
                    return

            if path == "/api/capital":
                ledger = load_capital_ledger()
                action = body.get("action", "add_transaction")
                if action == "add_transaction":
                    tx = {
                        "id": "tx_" + str(int(time.time() * 1000)),
                        "date": (body.get("date") or time.strftime("%Y-%m-%d")).strip(),
                        "type": (body.get("type") or "DEPOSIT").strip().upper(),
                        "account": (body.get("account") or "기타").strip(),
                        "amount": to_float(body.get("amount"), 0.0),
                        "memo": (body.get("memo") or "").strip(),
                        "createdAt": time.strftime("%Y-%m-%d %H:%M:%S"),
                    }
                    if tx["amount"] <= 0:
                        self._send_json({"error": "금액은 0보다 커야 합니다."}, status=400)
                        return
                    ledger.setdefault("manualTransactions", []).insert(0, tx)
                    save_capital_ledger(ledger)
                    self._send_json({"ok": True, "transaction": tx, "summary": get_capital_summary()})
                    return
                elif action == "delete_transaction":
                    tx_id = (body.get("id") or "").strip()
                    if tx_id.startswith("auto_"):
                        skipped = ledger.setdefault("skippedAutoIds", [])
                        if tx_id not in skipped:
                            skipped.append(tx_id)
                    ledger["manualTransactions"] = [
                        t for t in ledger.get("manualTransactions", []) if t.get("id") != tx_id
                    ]
                    save_capital_ledger(ledger)
                    self._send_json({"ok": True, "summary": get_capital_summary()})
                    return
                elif action == "update_base":
                    base_key = body.get("key")
                    if base_key and "baseSummary" in ledger and base_key in ledger["baseSummary"]:
                        item = ledger["baseSummary"][base_key]
                        if "net" in body:
                            item["net"] = to_float(body["net"])
                        if "deposit" in body:
                            item["deposit"] = to_float(body["deposit"])
                        if "withdraw" in body:
                            item["withdraw"] = to_float(body["withdraw"])
                        if "note" in body:
                            item["note"] = str(body["note"])
                        save_capital_ledger(ledger)
                    self._send_json({"ok": True, "summary": get_capital_summary()})
                    return

            if path == "/api/dividends":
                cfg = load_dividend_config()
                symbols_map = dict(cfg.get("symbols") or {})
                action = body.get("action", "upsert")
                sym = (body.get("symbol") or "").strip().upper()
                if not sym:
                    self._send_json({"error": "종목코드(symbol)가 필요합니다."}, status=400)
                    return
                if action == "upsert":
                    mode = (body.get("mode") or "YIELD_PCT").strip().upper()
                    if mode not in ("YIELD_PCT", "PER_SHARE"):
                        mode = "YIELD_PCT"
                    value = max(0.0, to_float(body.get("value"), 0.0))
                    raw_months = body.get("months") or []
                    months = sorted({int(m) for m in raw_months if str(m).isdigit() and 1 <= int(m) <= 12})
                    symbols_map[sym] = {
                        "mode": mode,
                        "value": value,
                        "months": months,
                        "note": (body.get("note") or "").strip(),
                    }
                    save_dividend_config(symbols_map)
                    self._send_json({"ok": True, "dividends": load_dividend_config()})
                    return
                elif action == "reset":
                    symbols_map.pop(sym, None)
                    save_dividend_config(symbols_map)
                    self._send_json({"ok": True, "dividends": load_dividend_config()})
                    return

            self._send_json({"error": "Not found"}, status=404)
        except Exception as e:
            self._send_json({"error": str(e)}, status=500)


def main():
    env = load_env()
    port = int(env.get("PORT", os.environ.get("PORT", 8080)))
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    sync_recurring_capital_transactions()
    threading.Thread(target=toss_client.ensure_universe_loaded, daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", port), AppHandler)
    print(f"Toss Invest Portfolio Server running at http://localhost:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
