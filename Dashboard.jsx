import React, { useState, useEffect, useRef, useCallback, useMemo, useTransition, useDeferredValue } from "react";
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
} from "recharts";
import {
  Shield, AlertTriangle, Activity, Wifi, Server, Globe,
  Upload, RefreshCw, Eye, ChevronDown, X, Zap, Database,
  Lock, Unlock, Terminal, Network, Clock, TrendingUp,
} from "lucide-react";



// ─────────────────────────────────────────────────────────────
// EVTX BINARY PARSER — Windows Event Log (.evtx)
// Pure JS, no libraries. Handles real Windows EVTX files.
// Extracts: EventID, timestamp, severity, computer, channel,
//           username, source IP, process name
// ─────────────────────────────────────────────────────────────
function parseEvtx(buf) {
  const bytes = new Uint8Array(buf);
  const dv    = new DataView(buf);

  // Verify ElfFile\x00 magic
  const FM = [0x45,0x6c,0x66,0x46,0x69,0x6c,0x65,0x00];
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== FM[i]) throw new Error("Not a valid .evtx file (bad magic)");
  }

  // FILETIME (100-ns intervals since 1601-01-01) → ISO string
  // Uses number arithmetic to avoid BigInt browser issues
  const EPOCH_DIFF_MS = 11644473600000; // ms between 1601 and 1970
  function filetimeToIso(lo, hi) {
    // FILETIME = hi*2^32 + lo  (in 100-ns units)
    // Convert to ms: divide by 10000
    const lo_u = lo >>> 0;
    const hi_u = hi >>> 0;
    // ms = hi * (2^32 / 10000) + lo / 10000
    const ms = hi_u * 429496.7296 + lo_u / 10000;
    return new Date(ms - EPOCH_DIFF_MS).toISOString();
  }

  // Extract UTF-16LE strings from a byte range
  // Returns array of strings with length >= minLen
  function extractStrings(arr, start, end, minLen) {
    minLen = minLen || 2;
    const results = [];
    let i = start;
    while (i < end - 3) {
      // UTF-16LE: alternating printable_byte, 0x00
      if (arr[i+1] === 0 && arr[i] >= 0x20 && arr[i] < 0x7f) {
        let j = i, s = "";
        while (j < end - 1 && arr[j+1] === 0 && arr[j] >= 0x20 && arr[j] < 0x7f) {
          s += String.fromCharCode(arr[j]);
          j += 2;
        }
        if (s.length >= minLen) results.push(s);
        i = j + 2;
      } else {
        i++;
      }
    }
    return results;
  }

  // EventID → [eventType, severity]
  const EMAP = {
    4624:["windows_logon","info"],
    4625:["windows_logon_fail","warning"],
    4634:["windows_logoff","info"],
    4647:["windows_logoff","info"],
    4648:["windows_logon_explicit","warning"],
    4672:["windows_special_priv","info"],
    4673:["windows_priv_use","warning"],
    4674:["windows_priv_use","warning"],
    4688:["windows_process_create","warning"],
    4689:["windows_process_exit","info"],
    4698:["windows_task_create","warning"],
    4699:["windows_task_delete","warning"],
    4702:["windows_task_update","warning"],
    4719:["windows_policy_change","critical"],
    4720:["windows_account_create","warning"],
    4722:["windows_account_enable","info"],
    4723:["windows_pw_change","warning"],
    4724:["windows_pw_reset","warning"],
    4725:["windows_account_disable","warning"],
    4726:["windows_account_delete","warning"],
    4728:["windows_group_member_add","warning"],
    4732:["windows_group_member_add","warning"],
    4740:["windows_account_lockout","critical"],
    4756:["windows_group_member_add","warning"],
    4768:["windows_kerberos_tgt","info"],
    4769:["windows_kerberos_service","info"],
    4771:["windows_kerberos_fail","warning"],
    4776:["windows_ntlm_fail","warning"],
    4778:["windows_session_reconnect","info"],
    4779:["windows_session_disconnect","info"],
    1102:["windows_log_clear","critical"],
    1100:["windows_shutdown","info"],
    4657:["windows_registry_change","warning"],
    4663:["windows_file_access","info"],
    4656:["windows_object_access","info"],
    4946:["windows_fw_rule_add","warning"],
    4947:["windows_fw_rule_change","warning"],
    4950:["windows_fw_setting_change","warning"],
    5140:["windows_share_access","info"],
    5145:["windows_share_check","info"],
    5152:["windows_fw_block","warning"],
    5156:["windows_fw_allow","info"],
    5157:["windows_fw_block","warning"],
    7034:["windows_service_crash","warning"],
    7036:["windows_service_state","info"],
    7040:["windows_service_change","warning"],
    7045:["windows_service_install","warning"],
  };

  // Set of all known EventIDs for fast lookup
  const KNOWN_IDS = new Set(Object.keys(EMAP).map(Number));

  // Level byte → severity string
  const LMAP = ["info","critical","error","warning","info","info"];

  const events = [];
  const FILE_HDR = 4096;
  const CHUNK_SZ = 65536;
  const CHUNK_HDR = 128;
  const REC_MAGIC = 0x00002a2a;

  // Read number of chunks from file header
  const numChunks = dv.getUint32(20, true) || 0;
  const totalChunks = Math.max(numChunks, Math.floor((bytes.length - FILE_HDR) / CHUNK_SZ));

  for (let ci = 0; ci < totalChunks + 1; ci++) {
    const chunkBase = FILE_HDR + ci * CHUNK_SZ;
    if (chunkBase + CHUNK_HDR >= bytes.length) break;

    // Verify chunk magic: ElfChnk\x00
    if (bytes[chunkBase]     !== 0x45 || bytes[chunkBase+1] !== 0x6c ||
        bytes[chunkBase+2]   !== 0x66 || bytes[chunkBase+3] !== 0x43) continue;

    // Get last record data offset within chunk
    let lastRecOff = dv.getUint32(chunkBase + 36, true) || 0;
    const chunkEnd = Math.min(chunkBase + CHUNK_SZ, bytes.length);

    let off = chunkBase + CHUNK_HDR;

    while (off + 24 < chunkEnd) {
      // Check for record magic
      if (dv.getUint32(off, true) !== REC_MAGIC) {
        off += 4;
        continue;
      }

      const recSize = dv.getUint32(off + 4, true);
      if (recSize < 28 || recSize > 0x20000 || off + recSize > chunkEnd + 4) {
        off += 4;
        continue;
      }

      // Timestamp at offset 16 (8 bytes FILETIME)
      const tsLo = dv.getUint32(off + 16, true);
      const tsHi = dv.getUint32(off + 20, true);
      const timestamp = filetimeToIso(tsLo, tsHi);

      // BinXML payload: starts at record offset 24
      const xmlOff = off + 24;
      const xmlEnd = Math.min(off + recSize, chunkEnd);
      const xmlLen = xmlEnd - xmlOff;
      if (xmlLen < 4) { off += recSize; continue; }

      // ── Extract EventID ──────────────────────────────────────
      // Scan first 256 bytes for known EventIDs as uint16 LE
      let eventId = 0;
      for (let i = 0; i < Math.min(256, xmlLen - 2); i++) {
        const v = bytes[xmlOff + i] | (bytes[xmlOff + i + 1] << 8);
        if (KNOWN_IDS.has(v)) { eventId = v; break; }
      }
      // If still 0, find any plausible EventID (100-9999, not 0x100/0x200 etc)
      if (!eventId) {
        for (let i = 0; i < Math.min(256, xmlLen - 2); i++) {
          const v = bytes[xmlOff + i] | (bytes[xmlOff + i + 1] << 8);
          if (v >= 100 && v < 9999 && v !== 0x100 && v !== 0x200 && v !== 0x300 && v !== 0x400) {
            eventId = v; break;
          }
        }
      }

      // ── Extract Level (severity) ─────────────────────────────
      // Level byte is typically byte 20-40 of BinXML
      let level = 4;
      for (let i = 4; i < Math.min(50, xmlLen); i++) {
        const v = bytes[xmlOff + i];
        if (v >= 1 && v <= 5 && bytes[xmlOff+i-1] === 0 && bytes[xmlOff+i+1] === 0) {
          level = v; break;
        }
      }

      // ── Extract UTF-16LE strings ─────────────────────────────
      const strs = extractStrings(bytes, xmlOff, xmlEnd, 2);

      // Classify strings into fields
      let computer = null, channel = null, username = null;
      let sourceIp = null, processName = null;

      const ipRe   = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
      const skipStrs = new Set(["SYSTEM","LocalService","NetworkService","LOCAL SERVICE","NETWORK SERVICE","NT AUTHORITY","MicrosoftWindows"]);

      for (const s of strs) {
        if (!sourceIp && ipRe.test(s) && s !== "0.0.0.0" && s !== "127.0.0.1" && s !== "::1") {
          sourceIp = s; continue;
        }
        if (!processName && s.toLowerCase().endsWith(".exe") && s.length < 80) {
          processName = s; continue;
        }
        if (!channel && /^(Security|System|Application|Setup|ForwardedEvents|Microsoft-Windows)/i.test(s)) {
          channel = s; continue;
        }
        if (!username && s.includes("\\") && s.length < 80 && !skipStrs.has(s)) {
          username = s; continue;
        }
        if (!username && !skipStrs.has(s) && /^[a-zA-Z][a-zA-Z0-9_.\-]{2,32}$/.test(s) && strs.indexOf(s) > 2) {
          username = s; continue;
        }
        if (!computer && /^[A-Za-z0-9][A-Za-z0-9\-_.]{1,62}$/.test(s) && !channel && strs.indexOf(s) <= 4) {
          computer = s;
        }
      }

      // ── Build event ──────────────────────────────────────────
      const [evType, evSev] = EMAP[eventId] || ["windows_event", LMAP[level] || "info"];
      const severity = evSev || LMAP[level] || "info";

      const parts = [`EventID:${eventId||"?"}`];
      if (computer)    parts.push(`Host:${computer}`);
      if (channel)     parts.push(`Ch:${channel}`);
      if (username)    parts.push(`User:${username}`);
      if (sourceIp)    parts.push(`IP:${sourceIp}`);
      if (processName) parts.push(processName);

      const isSuspicious = severity === "critical" || severity === "warning" ||
        [4625,4740,1102,4719,4698,7045,4688,5157,4946].includes(eventId);

      events.push({
        raw:       parts.join(" | "),
        timestamp,
        sourceIp,
        destIp:    null,
        sourcePort: null,
        destPort:  null,
        protocol:  channel && channel.toLowerCase().includes("security") ? "WINSEC" : "WINDOWS",
        eventType: evType,
        severity,
        eventId,
        computer,
        channel,
        username,
        processName,
        message:   parts.join(" | "),
        info:      parts.join(" | "),
        isSuspicious,
        attackCategory: isSuspicious ? (evType || "").replace("windows_","") : null,
      });

      off += recSize;
    }
  }

  if (events.length === 0) throw new Error("No EVTX records found — file may be corrupt or empty");
  return events;
}


// ─────────────────────────────────────────────────────────────
// PCAPNG + PCAP BINARY PARSER  ← THE FIX
// ─────────────────────────────────────────────────────────────
function parsePcapngBuffer(buf) {
  const bytes = new Uint8Array(buf);
  const dv = new DataView(buf);
  const packets = [];
  let off = 0;

  while (off + 8 <= bytes.length) {
    const btype = dv.getUint32(off, true);
    const blen  = dv.getUint32(off + 4, true);
    if (blen < 12 || off + blen > bytes.length) break;

    if (btype === 6 && blen >= 28) {           // Enhanced Packet Block
      const tsHi  = dv.getUint32(off + 12, true);
      const tsLo  = dv.getUint32(off + 16, true);
      const capLen = dv.getUint32(off + 20, true);
      const safe  = Math.min(capLen, blen - 32);
      if (safe > 0) {
        const ts = tsHi * 4294967296 + tsLo;
        const data = bytes.slice(off + 28, off + 28 + safe);
        packets.push(parseEthFrame(data, new Date(ts / 1000).toISOString(), safe));
      }
    } else if (btype === 3 && blen >= 16) {    // Simple Packet Block
      const capLen = dv.getUint32(off + 8, true);
      const safe = Math.min(capLen, blen - 16);
      if (safe > 0) {
        const data = bytes.slice(off + 12, off + 12 + safe);
        packets.push(parseEthFrame(data, new Date().toISOString(), safe));
      }
    }
    off += blen;
  }
  if (packets.length === 0) throw new Error("No packets found in pcapng");
  return packets;
}

function parsePcapBuffer(buf) {
  const dv = new DataView(buf);
  if (buf.byteLength < 24) throw new Error("File too small");
  const magic = dv.getUint32(0, false);
  const le = magic === 0xd4c3b2a1;
  if (!le && magic !== 0xa1b2c3d4) throw new Error(`Bad PCAP magic: 0x${magic.toString(16)}`);
  const bytes = new Uint8Array(buf);
  const packets = [];
  let off = 24;
  while (off + 16 <= buf.byteLength) {
    const tsSec  = dv.getUint32(off, le);
    const tsUsec = dv.getUint32(off + 4, le);
    const inclLen = dv.getUint32(off + 8, le);
    off += 16;
    if (off + inclLen > buf.byteLength) break;
    const data = bytes.slice(off, off + inclLen);
    const ts = new Date(tsSec * 1000 + Math.floor(tsUsec / 1000)).toISOString();
    packets.push(parseEthFrame(data, ts, inclLen));
    off += inclLen;
  }
  return packets;
}

function u16(a, o) { return (a[o] << 8) | a[o + 1]; }

function parseDnsName(data, off) {
  const labels = [];
  let pos = off;
  for (let i = 0; i < 64 && pos < data.length; i++) {
    const l = data[pos];
    if (l === 0) break;
    if ((l & 0xC0) === 0xC0) break;
    pos++;
    let s = "";
    for (let j = 0; j < l && pos + j < data.length; j++) s += String.fromCharCode(data[pos + j]);
    labels.push(s);
    pos += l;
  }
  return labels.join(".");
}

function parseEthFrame(p, timestamp, origLen) {
  const pkt = {
    timestamp,
    size: origLen,
    protocol: "OTHER",
    sourceIp: null, destIp: null,
    sourcePort: null, destPort: null,
    flags: [],
    info: "",
    eventType: "network_packet",
    severity: "info",
    isSuspicious: false,
  };

  if (p.length < 14) return pkt;
  const et = u16(p, 12);

  if (et === 0x0806) { pkt.protocol = "ARP";  pkt.info = "ARP packet"; return pkt; }
  if (et === 0x86DD) { pkt.protocol = "IPv6"; pkt.info = "IPv6 packet"; return pkt; }
  if (et !== 0x0800 || p.length < 34) return pkt;

  const ihl = (p[14] & 0x0f) * 4;
  const proto = p[23];
  pkt.sourceIp = `${p[26]}.${p[27]}.${p[28]}.${p[29]}`;
  pkt.destIp   = `${p[30]}.${p[31]}.${p[32]}.${p[33]}`;
  const pay = p.slice(14 + ihl);

  let sp = 0, dp = 0;
  if ((proto === 6 || proto === 17) && pay.length >= 4) { sp = u16(pay, 0); dp = u16(pay, 2); }
  pkt.sourcePort = sp;
  pkt.destPort   = dp;

  const lo = Math.min(sp, dp), hi = Math.max(sp, dp);
  if      (proto === 17 && (lo===53||hi===53))    pkt.protocol = "DNS";
  else if (proto === 6  && (lo===80||hi===80))    pkt.protocol = "HTTP";
  else if (proto === 6  && (lo===443||hi===443))  pkt.protocol = "HTTPS";
  else if (proto === 6  && (lo===22||hi===22))    pkt.protocol = "SSH";
  else if (proto === 6  && (lo===21||hi===21))    pkt.protocol = "FTP";
  else if (proto === 6)                            pkt.protocol = "TCP";
  else if (proto === 17)                           pkt.protocol = "UDP";
  else if (proto === 1)                            pkt.protocol = "ICMP";

  if (pkt.protocol === "DNS" && pay.length > 8) {
    const dd = pay.slice(8);
    if (dd.length > 12) {
      const name = parseDnsName(dd, 12);
      if (name) pkt.info = `DNS? ${name}`;
    }
  } else if (pkt.protocol === "HTTPS") {
    pkt.info = `TLS → ${pkt.destIp}:${dp}`;
  } else {
    pkt.info = `${pkt.protocol} ${sp}→${dp}`;
  }

  if (pkt.protocol === "SSH" || pkt.protocol === "FTP") pkt.severity = "warning";

  const portServices = {20:"FTP",21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",6379:"Redis",8080:"HTTP",8443:"HTTPS",27017:"MongoDB"};
  if (portServices[lo]) pkt.protocol = portServices[lo];

  return pkt;
}

// ─────────────────────────────────────────────────────────────
// UNIVERSAL PARSERS — auto-detects any log format
// nginx · apache · syslog · auth.log · windows events · json
// csv · suricata · zeek · snort · IIS · AWS VPC flow · generic
// ─────────────────────────────────────────────────────────────
function parseNginxLogLine(line) {
  const m = line.match(/^([\d.]+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s+[^"]+"\s+(\d+)\s+(\d+)/);
  if (!m) return null;
  const [, ip,,method,path,status,bytes] = m;
  const ev = { raw:line, timestamp:new Date().toISOString(), sourceIp:ip, method, path, statusCode:+status, bytes:+bytes, eventType:"web_request", severity:"info", isSuspicious:false, attackCategory:null, protocol:"HTTP" };
  if (+status>=400&&+status<500){ev.severity="warning";ev.isError=true;ev.eventType="web_client_error";}
  if (+status>=500){ev.severity="error";ev.isError=true;ev.eventType="web_server_error";}
  const p=path.toLowerCase();
  if(p.includes("../")||p.includes("union+select")||p.includes("1=1")||p.includes("<script")){ev.isSuspicious=true;ev.severity="critical";ev.attackCategory=p.includes("../")?"directory_traversal":p.includes("union")?"sql_injection":"xss";}
  const sens=["/admin","/wp-admin","/.env","/phpmyadmin","/.git","/backup","/shell","/cmd","/etc/passwd"];
  if(sens.some(s=>p.startsWith(s))){ev.isSuspicious=true;ev.severity=ev.severity==="critical"?"critical":"warning";ev.attackCategory=ev.attackCategory||"path_enumeration";}
  return ev;
}
// ─────────────────────────────────────────────────────────────────────
// FULL LINUX LOG PARSER
// Handles: auth.log, syslog, /var/log/secure, messages, kern.log,
//          dmesg, cron, sudo, su, PAM, audit, journalctl, UFW/iptables
// ─────────────────────────────────────────────────────────────────────
function parseSystemLogLine(line) {
  if (!line || !line.trim()) return null;

  // Standard syslog: "Mar 15 09:22:01 hostname service[pid]: message"
  // Also handles ISO timestamps: "2024-03-15T09:22:01.123Z hostname service: message"
  let host="", service="", pid=null, message="", timestamp=new Date().toISOString();

  const sysM = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)$/);
  const isoM = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)$/);
  const journalM = line.match(/^(\w{3}\s+\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)$/);

  if (sysM)     { timestamp=sysM[1]+" "+new Date().getFullYear(); host=sysM[2]; service=sysM[3]; pid=sysM[4]?+sysM[4]:null; message=sysM[5]; try{timestamp=new Date(timestamp).toISOString();}catch{} }
  else if(isoM) { timestamp=isoM[1]; host=isoM[2]; service=isoM[3]; pid=isoM[4]?+isoM[4]:null; message=isoM[5]; }
  else if(journalM){ timestamp=journalM[1]+" "+new Date().getFullYear(); host=journalM[2]; service=journalM[3]; pid=journalM[4]?+journalM[4]:null; message=journalM[5]; try{timestamp=new Date(timestamp).toISOString();}catch{} }
  else return null;

  const svc = service.toLowerCase();
  const ev = {
    raw:line, timestamp, host, service, pid, message,
    eventType:"linux_system", severity:"info",
    sourceIp:null, destIp:null, username:null, port:null,
    protocol:"SYSLOG", osType:"linux"
  };

  // ── SSH (sshd) ──────────────────────────────────────────────────────
  if (svc.includes("sshd")) {
    const fail = message.match(/Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)/);
    if(fail) { ev.eventType="ssh_failed_login"; ev.username=fail[1]; ev.sourceIp=fail[2]; ev.port=+fail[3]; ev.severity="warning"; return ev; }
    const ok = message.match(/Accepted (?:password|publickey) for (\S+) from ([\d.]+) port (\d+)/);
    if(ok) { ev.eventType="ssh_success_login"; ev.username=ok[1]; ev.sourceIp=ok[2]; ev.port=+ok[3]; ev.severity="info"; return ev; }
    const inv = message.match(/Invalid user (\S+) from ([\d.]+)/);
    if(inv) { ev.eventType="ssh_invalid_user"; ev.username=inv[1]; ev.sourceIp=inv[2]; ev.severity="warning"; return ev; }
    if(message.match(/Connection closed by ([\d.]+)/)) { const m2=message.match(/Connection closed by ([\d.]+)/); ev.eventType="ssh_disconnect"; ev.sourceIp=m2[1]; return ev; }
    if(message.includes("Received disconnect")) { const ip=message.match(/([\d.]+)/); if(ip) ev.sourceIp=ip[1]; ev.eventType="ssh_disconnect"; return ev; }
    if(message.includes("Did not receive identification")) { const ip=message.match(/from ([\d.]+)/); if(ip) ev.sourceIp=ip[1]; ev.eventType="ssh_scan"; ev.severity="warning"; return ev; }
    if(message.includes("maximum authentication attempts")) { ev.eventType="ssh_max_attempts"; ev.severity="warning"; return ev; }
  }

  // ── SUDO ────────────────────────────────────────────────────────────
  if (svc.includes("sudo")) {
    if(message.includes("authentication failure")) { const u=message.match(/ruser=(\S+)/); if(u) ev.username=u[1]; ev.eventType="sudo_auth_fail"; ev.severity="warning"; return ev; }
    const cmd = message.match(/COMMAND=(.*)/); if(cmd) { const u=message.match(/(\S+)\s*:/); if(u) ev.username=u[1]; ev.eventType="sudo_command"; ev.command=cmd[1].trim(); ev.severity="warning"; return ev; }
  }

  // ── SU (switch user) ────────────────────────────────────────────────
  if (svc === "su" || svc === "su-l") {
    if(message.includes("FAILED")) { const u=message.match(/by (\S+)/); if(u) ev.username=u[1]; ev.eventType="su_failed"; ev.severity="warning"; return ev; }
    if(message.includes("Successful")) { const u=message.match(/for (\S+)/); if(u) ev.username=u[1]; ev.eventType="su_success"; return ev; }
  }

  // ── PAM (pam_unix, pam_ldap etc.) ───────────────────────────────────
  if (svc.includes("pam") || message.includes("pam_unix")) {
    if(message.includes("authentication failure")) { const u=message.match(/user=(\S+)/); if(u) ev.username=u[1]; ev.eventType="pam_auth_fail"; ev.severity="warning"; return ev; }
    if(message.includes("session opened")) { const u=message.match(/for user (\S+)/); if(u) ev.username=u[1]; ev.eventType="pam_session_open"; return ev; }
    if(message.includes("session closed")) { const u=message.match(/for user (\S+)/); if(u) ev.username=u[1]; ev.eventType="pam_session_close"; return ev; }
    if(message.includes("account locked")) { const u=message.match(/user (\S+)/); if(u) ev.username=u[1]; ev.eventType="linux_account_lockout"; ev.severity="warning"; return ev; }
  }

  // ── CRON ────────────────────────────────────────────────────────────
  if (svc.includes("cron") || svc.includes("crond")) {
    if(message.includes("FAILED")) { ev.eventType="cron_fail"; ev.severity="warning"; return ev; }
    const cmd = message.match(/CMD \((.*)\)/); if(cmd) { const u=message.match(/\((\S+)\)/); if(u) ev.username=u[1]; ev.eventType="cron_exec"; ev.command=cmd[1]; return ev; }
  }

  // ── USERADD / USERDEL / USERMOD ─────────────────────────────────────
  if (svc.match(/useradd|userdel|usermod|groupadd|groupdel|passwd/)) {
    const u=message.match(/user '?(\S+)'?/i); if(u) ev.username=u[1];
    if(svc.includes("useradd")||message.includes("new user")) { ev.eventType="linux_user_created"; ev.severity="warning"; return ev; }
    if(svc.includes("userdel")||message.includes("delete user")) { ev.eventType="linux_user_deleted"; ev.severity="warning"; return ev; }
    if(svc.includes("passwd")||message.includes("changed password")) { ev.eventType="linux_pw_change"; ev.severity="info"; return ev; }
    ev.eventType="linux_user_change"; ev.severity="warning"; return ev;
  }

  // ── KERNEL / DMESG ──────────────────────────────────────────────────
  if (svc==="kernel"||svc==="kern"||svc==="dmesg") {
    ev.protocol="KERNEL";
    if(message.includes("UFW BLOCK")||message.includes("iptables")||message.includes("DROP")||message.includes("REJECT")) {
      ev.eventType="firewall"; ev.severity="warning";
      const src=message.match(/SRC=([\d.]+)/); if(src) ev.sourceIp=src[1];
      const dst=message.match(/DST=([\d.]+)/); if(dst) ev.destIp=dst[1];
      const dpt=message.match(/DPT=(\d+)/); if(dpt) ev.destPort=+dpt[1];
      return ev;
    }
    if(message.includes("Out of memory")||message.includes("OOM")) { ev.eventType="linux_oom_kill"; ev.severity="critical"; return ev; }
    if(message.includes("segfault")||message.includes("general protection")) { ev.eventType="linux_segfault"; ev.severity="error"; return ev; }
    if(message.includes("Call Trace")||message.includes("BUG:")) { ev.eventType="linux_kernel_panic"; ev.severity="critical"; return ev; }
    if(message.includes("error")||message.includes("fail")) { ev.severity="warning"; }
    ev.eventType="linux_kernel"; return ev;
  }

  // ── SYSTEMD ─────────────────────────────────────────────────────────
  if (svc.includes("systemd")) {
    if(message.includes("Started")) { ev.eventType="linux_service_start"; const s=message.match(/Started (.+)\./); if(s) ev.serviceName=s[1]; return ev; }
    if(message.includes("Stopped")||message.includes("Stopping")) { ev.eventType="linux_service_stop"; const s=message.match(/Stopp(?:ed|ing) (.+)\./); if(s) ev.serviceName=s[1]; return ev; }
    if(message.includes("Failed")) { ev.eventType="linux_service_fail"; ev.severity="error"; return ev; }
    ev.eventType="linux_systemd"; return ev;
  }

  // ── AUDITD ──────────────────────────────────────────────────────────
  if (svc.includes("audit")||svc.includes("auditd")) {
    ev.protocol="AUDIT";
    if(message.includes("USER_LOGIN")) { ev.eventType="linux_login"; const u=message.match(/acct="(\S+)"/); if(u) ev.username=u[1]; return ev; }
    if(message.includes("USER_AUTH")) { const u=message.match(/acct="(\S+)"/); if(u) ev.username=u[1]; if(message.includes("failed")) { ev.eventType="linux_auth_fail"; ev.severity="warning"; } else ev.eventType="linux_auth_ok"; return ev; }
    if(message.includes("EXECVE")||message.includes("SYSCALL")) { ev.eventType="linux_syscall"; return ev; }
    if(message.includes("PROCTITLE")) { ev.eventType="linux_process"; return ev; }
    ev.eventType="linux_audit"; return ev;
  }

  // ── APACHE / NGINX (error log format) ───────────────────────────────
  if (svc.match(/apache|httpd|nginx/) || message.match(/\[(error|warn|notice|info|debug)\]/)) {
    const lvl=message.match(/\[(error|warn|crit|alert|emerg)\]/i);
    if(lvl) ev.severity=lvl[1].toLowerCase()==="error"?"error":"warning";
    ev.eventType="web_error";
    const ip=message.match(/client (\d+\.\d+\.\d+\.\d+)/); if(ip) ev.sourceIp=ip[1];
    return ev;
  }

  // ── POSTFIX / MAIL ──────────────────────────────────────────────────
  if (svc.match(/postfix|sendmail|dovecot|exim/)) {
    ev.protocol="MAIL";
    if(message.includes("reject")||message.includes("NOQUEUE")) { ev.eventType="mail_reject"; ev.severity="warning"; return ev; }
    if(message.includes("authentication failed")) { ev.eventType="mail_auth_fail"; ev.severity="warning"; return ev; }
    ev.eventType="mail_event"; return ev;
  }

  // ── FIREWALL (standalone UFW/iptables lines) ─────────────────────────
  if (message.includes("UFW BLOCK")||message.includes("iptables")||message.includes("[UFW")) {
    ev.eventType="firewall"; ev.severity="warning"; ev.protocol="FIREWALL";
    const src=message.match(/SRC=([\d.]+)/); if(src) ev.sourceIp=src[1];
    const dst=message.match(/DST=([\d.]+)/); if(dst) ev.destIp=dst[1];
    return ev;
  }

  // ── Generic IP extraction fallback ──────────────────────────────────
  const ip=message.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/); if(ip) ev.sourceIp=ip[1];
  if(message.toLowerCase().includes("error")||message.toLowerCase().includes("fail")) ev.severity="warning";
  if(message.toLowerCase().includes("critical")||message.toLowerCase().includes("emerg")) ev.severity="critical";
  return ev;
}
function parseWindowsEventLine(line) {
  const m = line.match(/(\d{1,2}\/\d{1,2}\/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+[AP]M)\s+(.+?)\s+(\d{4,5})\s+(.*)/);
  if (!m) return null;
  const [,ts,source,eventId,message] = m;
  const ev = { raw:line, timestamp:new Date(ts).toISOString(), source, eventId:+eventId, message, eventType:"windows_event", severity:"info", sourceIp:null, username:null, protocol:"WINDOWS" };
  if([4625,4771,4776].includes(+eventId)){ev.severity="warning";ev.eventType="windows_logon_failure";}
  if([4624].includes(+eventId))ev.eventType="windows_logon_success";
  if([4688,4698,4720].includes(+eventId)){ev.severity="warning";ev.eventType="windows_process_create";}
  if([1102,4719].includes(+eventId)){ev.severity="critical";ev.eventType="windows_audit_clear";}
  const ip=message.match(/([\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3})/);if(ip)ev.sourceIp=ip[1];
  const user=message.match(/Account Name:\s+(\S+)/i);if(user)ev.username=user[1];
  return ev;
}
function parseJsonLogLine(line) {
  try {
    const obj = JSON.parse(line);
    if (typeof obj !== "object" || obj === null) return null;
    return {
      raw:line,
      timestamp:obj.timestamp||obj.time||obj["@timestamp"]||obj.ts||obj.date||new Date().toISOString(),
      sourceIp:obj.src_ip||obj.source_ip||obj.clientip||obj.remote_addr||obj.src||obj.ip||null,
      destIp:obj.dst_ip||obj.dest_ip||obj.server_ip||obj.dst||null,
      sourcePort:obj.src_port||obj.source_port||null,
      destPort:obj.dst_port||obj.dest_port||obj.port||null,
      protocol:obj.proto||obj.protocol||obj.network_protocol||"JSON",
      eventType:obj.event_type||obj.type||obj.category||"json_log",
      severity:obj.severity||obj.level||obj.priority||"info",
      message:obj.message||obj.msg||obj.log||JSON.stringify(obj).slice(0,120),
      method:obj.method||obj.http_method||null,
      path:obj.path||obj.uri||obj.url||obj.request||null,
      statusCode:obj.status||obj.status_code||obj.response_code||null,
      username:obj.user||obj.username||obj.account||null,
      isSuspicious:false, attackCategory:null,
    };
  } catch { return null; }
}
function parseCsvLogLine(line, headers) {
  if (!headers || !line.trim()) return null;
  const vals = line.split(",").map(v => v.trim().replace(/^"|"$/g,""));
  if (vals.length < 2) return null;
  const obj = {};
  headers.forEach((h,i) => { obj[h.toLowerCase().replace(/\s+/g,"_")] = vals[i]||""; });
  return {
    raw:line, timestamp:obj.timestamp||obj.time||obj.date||obj.datetime||new Date().toISOString(),
    sourceIp:obj.src_ip||obj.source_ip||obj.src||obj.client_ip||obj.ip||null,
    destIp:obj.dst_ip||obj.dest_ip||obj.dst||null,
    sourcePort:+obj.src_port||null, destPort:+obj.dst_port||+obj.port||null,
    protocol:obj.proto||obj.protocol||"CSV",
    eventType:obj.event_type||obj.type||obj.action||"csv_log",
    severity:obj.severity||obj.level||"info",
    message:Object.values(obj).join(" | ").slice(0,120),
    statusCode:+obj.status||+obj.status_code||null,
    username:obj.user||obj.username||null,
    isSuspicious:false, attackCategory:null,
  };
}
function parseSuricataLine(line) {
  try {
    const obj = JSON.parse(line);
    if (!obj.event_type) return null;
    const ev = { raw:line, timestamp:obj.timestamp||new Date().toISOString(), sourceIp:obj.src_ip||null, destIp:obj.dest_ip||null, sourcePort:obj.src_port||null, destPort:obj.dest_port||null, protocol:obj.proto||"SURICATA", eventType:"suricata_"+obj.event_type, severity:"info", message:"", isSuspicious:false, attackCategory:null };
    if(obj.alert){ev.severity=obj.alert.severity===1?"critical":obj.alert.severity===2?"warning":"info";ev.message=obj.alert.signature||"";ev.isSuspicious=true;ev.attackCategory=obj.alert.category||"alert";ev.eventType="suricata_alert";}
    if(obj.dns)ev.message=`DNS ${obj.dns.type||""} ${obj.dns.rrname||""}`;
    if(obj.http){ev.message=`${obj.http.http_method||""} ${obj.http.url||""}`;ev.protocol="HTTP";ev.statusCode=obj.http.status;}
    return ev;
  } catch { return null; }
}
function parseZeekLine(line, fields) {
  if (line.startsWith("#")||!fields) return null;
  const vals = line.split("\t"), obj = {};
  fields.forEach((f,i) => { obj[f]=vals[i]||"-"; });
  return {
    raw:line, timestamp:obj.ts?new Date(parseFloat(obj.ts)*1000).toISOString():new Date().toISOString(),
    sourceIp:obj["id.orig_h"]||null, destIp:obj["id.resp_h"]||null,
    sourcePort:+obj["id.orig_p"]||null, destPort:+obj["id.resp_p"]||null,
    protocol:obj.proto||obj.service||"ZEEK", eventType:"zeek_conn", severity:"info",
    message:`${obj["id.orig_h"]||""}:${obj["id.orig_p"]||""} -> ${obj["id.resp_h"]||""}:${obj["id.resp_p"]||""}`,
    bytes:+obj.orig_bytes||0, username:null, isSuspicious:false, attackCategory:null,
  };
}
function parseIISLogLine(line) {
  if (line.startsWith("#")) return null;
  const parts = line.split(" ");
  if (parts.length < 10) return null;
  const [date,time,sip,method,uri,,port,,cip,,status] = parts;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const ev = { raw:line, timestamp:new Date(`${date}T${time}Z`).toISOString(), sourceIp:cip||null, destIp:sip||null, destPort:+port||80, protocol:"HTTP", method, path:uri, statusCode:+status||0, eventType:"web_request", severity:"info", message:`${method} ${uri} ${status}`, isSuspicious:false, attackCategory:null };
  if(+status>=400&&+status<500)ev.severity="warning";
  if(+status>=500)ev.severity="error";
  return ev;
}
function parseAWSFlowLine(line) {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 14||!/^\d+$/.test(parts[0])) return null;
  const [,,, src,dst,sport,dport,proto,,bytes,start,,action] = parts;
  const pm={"6":"TCP","17":"UDP","1":"ICMP"};
  return { raw:line, timestamp:new Date(+start*1000).toISOString(), sourceIp:src, destIp:dst, sourcePort:+sport, destPort:+dport, protocol:pm[proto]||"IP", eventType:action==="REJECT"?"firewall":"network_packet", severity:action==="REJECT"?"warning":"info", message:`${action} ${src}:${sport} -> ${dst}:${dport}`, isSuspicious:action==="REJECT", attackCategory:action==="REJECT"?"blocked":null, bytes:+bytes||0 };
}
function parseSnortLine(line) {
  const m = line.match(/\[\*\*\]\s+\[(\d+:\d+:\d+)\]\s+(.+?)\s+\[\*\*\]/);
  if (!m) return null;
  const ipM = line.match(/([\d.]+):?(\d+)?\s*->\s*([\d.]+):?(\d+)?/);
  return { raw:line, timestamp:new Date().toISOString(), sourceIp:ipM?.[1]||null, destIp:ipM?.[3]||null, sourcePort:+ipM?.[2]||null, destPort:+ipM?.[4]||null, protocol:"SNORT", eventType:"snort_alert", severity:"critical", message:m[2], isSuspicious:true, attackCategory:"alert" };
}
function parseGenericLine(line) {
  if (!line.trim()||line.startsWith("#")||line.startsWith("//")) return null;
  const ipM = line.match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g);
  const tsM = line.match(/\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}/);
  if (!ipM&&!tsM) return null;
  const sev = /error|fail|critical|attack|block|deny|reject|alert|warn/i.test(line)?"warning":"info";
  return { raw:line, timestamp:tsM?new Date(tsM[0]).toISOString():new Date().toISOString(), sourceIp:ipM?.[0]||null, destIp:ipM?.[1]||null, protocol:"LOG", eventType:"generic_log", severity:sev, message:line.slice(0,120), isSuspicious:false, attackCategory:null };
}
function parseAnyTextFile(text, filename) {
  const lines = text.split("\n");
  const events = [];
  const nm = filename.toLowerCase();
  const nonEmpty = lines.filter(l=>l.trim()&&!l.startsWith("#")).slice(0,10);
  const sample = nonEmpty.join("\n");
  const isJson = nonEmpty.slice(0,5).every(l=>{try{JSON.parse(l);return true;}catch{return false;}});
  const isCsv = nm.endsWith(".csv")||(lines[0]&&lines[0].includes(",")&&lines[0].split(",").length>3&&!/^\d{1,3}\.\d/.test(lines[0]));
  const isZeek = lines.some(l=>l.startsWith("#fields"))||nm.includes("zeek")||nm.includes("bro");
  const isIIS = lines.some(l=>l.startsWith("#Software: Microsoft"))||nm.includes("iis");
  const isAWS = (/^version\s+account/i.test(lines[0]))||nm.includes("vpc")||nm.includes("flow");
  const isSuricata = (isJson&&sample.includes("event_type"))||nm.includes("suricata")||nm.includes("eve");
  const isSnort = lines.some(l=>l.includes("[**]"))||nm.includes("snort");
  const isNginx = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s/.test(sample)||nm.includes("access")||nm.includes("nginx")||nm.includes("apache");
  // Linux syslog: standard syslog, auth, kern, cron, sudo, audit, journalctl, dmesg
  const isSyslog = /^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}/.test(sample)
    || /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(sample)
    || nm.includes("auth") || nm.includes("syslog") || nm.includes("messages")
    || nm.includes("secure") || nm.includes("kern") || nm.includes("dmesg")
    || nm.includes("cron") || nm.includes("audit") || nm.includes("sudo")
    || nm.includes("mail") || nm.includes("daemon") || nm.includes("user")
    || nm.includes("debug") || nm.includes("lpr") || nm.includes("news")
    || nm.includes("journal") || nm.includes("boot") || nm.includes("dpkg")
    || nm.includes("apt") || nm.includes("faillog") || nm.includes("wtmp")
    || nm.includes("btmp") || nm.includes("lastlog");
  const isWindows = nm.includes("event")||nm.includes("windows")||/\d{1,2}\/\d{1,2}\/\d{4}/.test(sample);

  let zeekFields = null;
  if (isZeek){const fl=lines.find(l=>l.startsWith("#fields"));if(fl)zeekFields=fl.replace("#fields\t","").split("\t");}
  let csvHeaders = null;
  if (isCsv&&lines[0]) csvHeaders=lines[0].split(",").map(h=>h.trim().replace(/^"|"$/g,""));

  lines.forEach((rawLine, idx) => {
    if ((isCsv||isAWS||isIIS)&&idx===0) return;
    const line = rawLine.trim();
    if (!line) return;
    let ev = null;
    if(isSuricata)       ev=parseSuricataLine(line);
    else if(isSnort)     ev=parseSnortLine(line);
    else if(isJson)      ev=parseJsonLogLine(line);
    else if(isZeek)      ev=parseZeekLine(line,zeekFields);
    else if(isCsv)       ev=parseCsvLogLine(line,idx===0?null:csvHeaders);
    else if(isIIS)       ev=parseIISLogLine(line);
    else if(isAWS)       ev=parseAWSFlowLine(line);
    else if(isNginx)     ev=parseNginxLogLine(line)||parseGenericLine(line);
    else if(isSyslog)    ev=parseSystemLogLine(line)||parseGenericLine(line);
    else if(isWindows)   ev=parseWindowsEventLine(line)||parseSystemLogLine(line)||parseGenericLine(line);
    else ev=parseNginxLogLine(line)||parseSystemLogLine(line)||parseSuricataLine(line)||parseSnortLine(line)||parseJsonLogLine(line)||parseWindowsEventLine(line)||parseIISLogLine(line)||parseAWSFlowLine(line)||parseGenericLine(line);
    if(ev) events.push(ev);
  });
  return events;
}

// ─────────────────────────────────────────────────────────────
// UNIVERSAL THREAT DETECTION ENGINE
// Works across ALL log types: SSH, Windows, Web, Network, EVTX
// ─────────────────────────────────────────────────────────────
function runThreatDetection(events) {
  const alerts = [];
  const seen = new Set(); // dedup alerts

  const push = (id, obj) => { if (!seen.has(id)) { seen.add(id); alerts.push({ id, ...obj, timestamp: new Date().toISOString() }); } };

  // Counters
  const sshFails = {}, web404s = {}, winLogonFails = {}, firewallBlocks = {};
  const winLockouts = {}, winPriv = {}, portScans = {}, trafficSpike = {};
  const webAttacks = [], suspiciousEvents = [];

  for (const ev of events) {
    const ip = ev.sourceIp || "unknown";
    const et = ev.eventType || "";
    const eid = ev.eventId || 0;

    // ── SSH brute force ──
    if ((et === "ssh_failed_login" || et === "pam_auth_fail" || et === "linux_auth_fail") && ev.sourceIp) {
      sshFails[ip] = (sshFails[ip] || 0) + 1;
    }
    if (et === "linux_account_lockout") {
      const key = ev.username || ip;
      winLockouts[key] = (winLockouts[key]||0) + 1;
    }

    // ── Web 404 scan ──
    if (ev.statusCode === 404 && ev.sourceIp) {
      web404s[ip] = (web404s[ip] || 0) + 1;
    }

    // ── Web attacks ──
    if (ev.isSuspicious && ev.attackCategory) {
      webAttacks.push(ev);
    }

    // ── Windows logon failures (4625, 4771, 4776) ──
    if ([4625, 4771, 4776].includes(eid) || et === "windows_logon_fail") {
      const key = ev.sourceIp || ev.computer || ev.username || "unknown";
      winLogonFails[key] = (winLogonFails[key] || 0) + 1;
    }

    // ── Windows account lockout (4740) ──
    if (eid === 4740 || et === "windows_account_lockout") {
      const key = ev.username || ev.computer || ip;
      winLockouts[key] = (winLockouts[key] || 0) + 1;
    }

    // ── Windows audit log cleared (1102) ──
    if (eid === 1102 || et === "windows_log_clear") {
      push(`LOG_CLEAR_${ip}`, { ruleId:"LOG_CLEAR", name:"Audit Log Cleared", severity:"critical", sourceIp:ev.sourceIp, details:{ computer:ev.computer, user:ev.username }, description:`Windows audit log was cleared${ev.computer?" on "+ev.computer:""}` });
    }

    // ── Windows policy change (4719) ──
    if (eid === 4719 || et === "windows_policy_change") {
      push(`POLICY_${ip}`, { ruleId:"WIN_POLICY", name:"Security Policy Changed", severity:"critical", sourceIp:ev.sourceIp, details:{ computer:ev.computer }, description:"Windows security policy was modified" });
    }

    // ── Windows scheduled task created (4698) ──
    if (eid === 4698 || et === "windows_task_create") {
      push(`TASK_${ip}_${ev.username}`, { ruleId:"WIN_TASK", name:"Scheduled Task Created", severity:"high", sourceIp:ev.sourceIp, details:{ user:ev.username, computer:ev.computer }, description:`Scheduled task created${ev.username?" by "+ev.username:""}` });
    }

    // ── Windows service installed (7045) ──
    if (eid === 7045 || et === "windows_service_install") {
      push(`SVC_${ip}`, { ruleId:"WIN_SERVICE", name:"New Service Installed", severity:"high", sourceIp:ev.sourceIp, details:{ computer:ev.computer, user:ev.username }, description:"A new Windows service was installed" });
    }

    // ── Windows suspicious process (4688) ──
    if ((eid === 4688 || et === "windows_process_create") && ev.processName) {
      const suspicious = ["powershell.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","regsvr32.exe","rundll32.exe","certutil.exe","bitsadmin.exe","net.exe","whoami.exe"];
      if (suspicious.some(p => ev.processName?.toLowerCase().includes(p.replace(".exe","")))) {
        push(`PROC_${ip}_${ev.processName}`, { ruleId:"SUSP_PROCESS", name:"Suspicious Process", severity:"high", sourceIp:ev.sourceIp, details:{ process:ev.processName, user:ev.username }, description:`Suspicious process executed: ${ev.processName}` });
      }
    }

    // ── Firewall blocks ──
    if ((et === "firewall" || et === "windows_fw_block") && ev.sourceIp) {
      firewallBlocks[ip] = (firewallBlocks[ip] || 0) + 1;
    }

    // ── Suricata/Snort alerts ──
    if (ev.isSuspicious && (et.startsWith("suricata_alert") || et === "snort_alert")) {
      push(`IDS_${ip}_${ev.message?.slice(0,30)}`, { ruleId:"IDS_ALERT", name:"IDS Alert", severity:ev.severity||"warning", sourceIp:ev.sourceIp, details:{ signature:ev.message }, description:ev.message||"IDS signature triggered" });
    }

    // ── AWS VPC rejected traffic ──
    if (et === "firewall" && ev.message?.includes("REJECT")) {
      firewallBlocks[ip] = (firewallBlocks[ip] || 0) + 1;
    }

    // ── Generic critical/warning events ──
    if (ev.severity === "critical" && !ev.isSuspicious) {
      push(`CRIT_${et}_${ip}`, { ruleId:"CRITICAL_EVENT", name:"Critical Event", severity:"critical", sourceIp:ev.sourceIp, details:{ type:et, message:(ev.message||ev.info||"").slice(0,80) }, description:(ev.message||ev.info||et).slice(0,120) });
    }
  }

  // ── Threshold alerts ──
  Object.entries(sshFails).forEach(([ip, c]) => {
    if (c >= 5) push(`SSH_BF_${ip}`, { ruleId:"SSH_BRUTE_FORCE", name:"SSH Brute Force", severity:"high", sourceIp:ip, details:{ attempts:c }, description:`${c} failed SSH logins from ${ip}` });
  });

  Object.entries(winLogonFails).forEach(([key, c]) => {
    if (c >= 5) push(`WIN_BF_${key}`, { ruleId:"WIN_BRUTE_FORCE", name:"Windows Logon Brute Force", severity:"high", sourceIp:key, details:{ attempts:c }, description:`${c} failed Windows logon attempts for ${key}` });
  });

  Object.entries(winLockouts).forEach(([key, c]) => {
    push(`WIN_LOCK_${key}`, { ruleId:"WIN_LOCKOUT", name:"Account Lockout", severity:"high", sourceIp:key, details:{ account:key, count:c }, description:`Account locked out: ${key}` });
  });

  Object.entries(web404s).forEach(([ip, c]) => {
    if (c >= 8) push(`WEB_SCAN_${ip}`, { ruleId:"WEB_DIR_SCAN", name:"Web Directory Scan", severity:"medium", sourceIp:ip, details:{ count:c }, description:`${c} HTTP 404s from ${ip} — directory enumeration` });
  });

  Object.entries(firewallBlocks).forEach(([ip, c]) => {
    if (c >= 5) push(`FW_${ip}`, { ruleId:"FW_BLOCK", name:"Repeated Firewall Blocks", severity:"medium", sourceIp:ip, details:{ count:c }, description:`${c} firewall blocks from ${ip}` });
  });

  webAttacks.slice(0, 50).forEach((ev, i) => {
    push(`WEB_ATK_${i}_${ev.sourceIp}`, { ruleId:"WEB_ATTACK", name:"Web Application Attack", severity:"critical", sourceIp:ev.sourceIp, details:{ type:ev.attackCategory, path:ev.path }, description:`${(ev.attackCategory||"attack").replace(/_/g," ")} in ${ev.path||"request"}` });
  });

  return alerts.sort((a,b) => {
    const order = { critical:0, high:1, medium:2, low:3, info:4 };
    return (order[a.severity]||4) - (order[b.severity]||4);
  });
}

// Keep old names as aliases so processEvents still works
const detectBruteForce = () => [];
const detectWebScan    = () => [];
const detectWebAttacks = () => [];


// ─────────────────────────────────────────────────────────────
// COLOR PALETTE
// ─────────────────────────────────────────────────────────────
const C = {
  bg: "#030712", panel: "#0a0f1e", panelBorder: "#1a2744",
  accent: "#00d4ff", accentDim: "#0066aa", green: "#00ff88",
  yellow: "#ffcc00", orange: "#ff8800", red: "#ff3355",
  purple: "#aa44ff", text: "#c8d8f0", textDim: "#5a7090",
  critical: "#ff3355", high: "#ff8800", medium: "#ffcc00", low: "#00d4ff",
};
const PROTOCOL_COLORS = { TCP:"#00d4ff", UDP:"#00ff88", ICMP:"#ffcc00", HTTP:"#aa44ff", HTTPS:"#ff8800", DNS:"#ff3355", SSH:"#44ffcc", FTP:"#ff44aa", OTHER:"#5a7090" };
const SEVERITY_COLORS = { critical:C.red, high:C.orange, medium:C.yellow, low:C.accent, info:C.textDim, warning:C.orange, error:C.red };





function GlowCard({ children, style = {}, className = "" }) {
  return (
    <div className={className} style={{ background:C.panel, border:`1px solid ${C.panelBorder}`, borderRadius:8, padding:16, position:"relative", overflow:"hidden", ...style }}>
      <div style={{ position:"absolute", inset:0, background:`radial-gradient(ellipse at top left, ${C.accentDim}11 0%, transparent 60%)`, pointerEvents:"none" }} />
      {children}
    </div>
  );
}

function MetricCard({ icon: Icon, label, value, color = C.accent, sublabel }) {
  return (
    <GlowCard style={{ flex:1, minWidth:140 }}>
      <div style={{ display:"flex", alignItems:"center", gap:10, marginBottom:8 }}>
        <Icon size={18} color={color} />
        <span style={{ color:C.textDim, fontSize:11, textTransform:"uppercase", letterSpacing:2, fontFamily:"'Courier New', monospace" }}>{label}</span>
      </div>
      <div style={{ color, fontSize:32, fontWeight:700, fontFamily:"'Courier New', monospace", letterSpacing:-1 }}>{value}</div>
      {sublabel && <div style={{ color:C.textDim, fontSize:11, marginTop:4, fontFamily:"monospace" }}>{sublabel}</div>}
    </GlowCard>
  );
}

function SeverityBadge({ severity }) {
  const colors = { critical:C.red, high:C.orange, medium:C.yellow, low:C.accent, info:C.textDim, warning:C.orange };
  const c = colors[severity] || C.textDim;
  return (
    <span style={{ background:`${c}22`, border:`1px solid ${c}66`, borderRadius:3, color:c, fontSize:10, padding:"2px 6px", textTransform:"uppercase", fontFamily:"monospace", letterSpacing:1, fontWeight:700 }}>{severity}</span>
  );
}

function PulsingDot({ color = C.green, size = 8 }) {
  return (
    <span style={{ position:"relative", display:"inline-block", width:size, height:size }}>
      <span style={{ position:"absolute", inset:0, borderRadius:"50%", background:color, opacity:0.5, animation:"ping 1.5s cubic-bezier(0,0,0.2,1) infinite" }} />
      <span style={{ position:"absolute", inset:0, borderRadius:"50%", background:color }} />
    </span>
  );
}

function LogsList({ events }) {
  const [search,     setSearch]     = useState("");
  const [sevFilter,  setSevFilter]  = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [page,       setPage]       = useState(0);
  const PAGE = 100;

  // Linux event type → human readable
  const LINUX_LABELS = {
    "ssh_failed_login":"SSH Failed Login","ssh_success_login":"SSH Login OK","ssh_invalid_user":"SSH Invalid User",
    "ssh_disconnect":"SSH Disconnect","ssh_scan":"SSH Scan","ssh_max_attempts":"SSH Max Attempts",
    "sudo_command":"Sudo Command","sudo_auth_fail":"Sudo Auth Fail",
    "su_failed":"SU Failed","su_success":"SU Success",
    "pam_auth_fail":"PAM Auth Fail","pam_session_open":"PAM Session Open","pam_session_close":"PAM Session Close",
    "linux_account_lockout":"Account Lockout","linux_user_created":"User Created","linux_user_deleted":"User Deleted",
    "linux_pw_change":"Password Changed","linux_user_change":"User Modified",
    "cron_exec":"Cron Job","cron_fail":"Cron Failed",
    "linux_service_start":"Service Started","linux_service_stop":"Service Stopped","linux_service_fail":"Service Failed",
    "linux_systemd":"Systemd Event","linux_kernel":"Kernel Event","linux_kernel_panic":"Kernel Panic",
    "linux_oom_kill":"OOM Kill","linux_segfault":"Segfault","linux_syscall":"Syscall",
    "linux_process":"Process","linux_audit":"Audit Event","linux_auth_fail":"Auth Failed","linux_auth_ok":"Auth OK","linux_login":"User Login",
    "firewall":"Firewall Block","web_error":"Web Error","web_request":"Web Request","web_client_error":"HTTP Error","web_server_error":"Server Error",
    "mail_reject":"Mail Rejected","mail_auth_fail":"Mail Auth Fail","mail_event":"Mail Event",
    "windows_logon":"Win Logon","windows_logon_fail":"Win Logon Fail","windows_logon_explicit":"Win Explicit Logon",
    "windows_logoff":"Win Logoff","windows_process_create":"Win Process","windows_task_create":"Win Task",
    "windows_service_install":"Win Service Install","windows_account_lockout":"Win Lockout","windows_log_clear":"Win Log Cleared",
    "windows_policy_change":"Win Policy Change","windows_registry_change":"Win Registry","windows_firewall_block":"Win FW Block",
    "network_packet":"Network Packet","suricata_alert":"IDS Alert","snort_alert":"Snort Alert","zeek_conn":"Zeek Conn",
    "system":"System","linux_system":"Linux System","json_log":"JSON Log","csv_log":"CSV Log","generic_log":"Generic",
    "windows_event":"Windows Event","windows_audit_clear":"Win Audit Clear",
  };

  // All unique event types for the filter dropdown
  const allTypes = useMemo(() => {
    const s = new Set(events.map(e=>e.eventType).filter(Boolean));
    return [...s].sort();
  }, [events]);

  // Filtered list
  const filtered = useMemo(() => {
    let base = events;
    if (sevFilter !== "all") base = base.filter(e=>e.severity===sevFilter);
    if (typeFilter !== "all") base = base.filter(e=>e.eventType===typeFilter);
    if (search.trim()) {
      const q = search.toLowerCase();
      base = base.filter(e=>
        (e.message||"").toLowerCase().includes(q)||
        (e.raw||"").toLowerCase().includes(q)||
        (e.username||"").toLowerCase().includes(q)||
        (e.sourceIp||"").includes(q)||
        (e.host||"").toLowerCase().includes(q)||
        (e.computer||"").toLowerCase().includes(q)||
        (e.service||"").toLowerCase().includes(q)||
        (e.protocol||"").toLowerCase().includes(q)||
        String(e.eventId||"").includes(q)||
        (e.eventType||"").toLowerCase().includes(q)
      );
    }
    return base;
  }, [events, search, sevFilter, typeFilter]);

  // Reset page when filter changes
  useEffect(() => {
    setPage(0);
  }, [search, sevFilter, typeFilter]);

  const page_data = filtered.slice(page*PAGE, (page+1)*PAGE);
  const totalPages = Math.ceil(filtered.length / PAGE);

  const sC = s=>({critical:C.red,error:C.red,warning:C.orange,info:C.accent}[s]||C.textDim);
  const icon = e => {
    const t = e.eventType||"";
    if(t.includes("fail")||t.includes("error")||t.includes("block")||t.includes("reject")) return "🚫";
    if(t.includes("ssh_success")||t.includes("logon")&&!t.includes("fail")) return "🔓";
    if(t.includes("sudo")||t.includes("priv")) return "🔑";
    if(t.includes("firewall")||t.includes("fw")) return "🛡";
    if(t.includes("kernel")||t.includes("oom")||t.includes("panic")) return "💥";
    if(t.includes("cron")) return "📅";
    if(t.includes("service")||t.includes("systemd")) return "🔧";
    if(t.includes("user_creat")||t.includes("user_add")) return "👤";
    if(t.includes("web")) return "🌐";
    if(t.includes("mail")) return "📧";
    if(t.includes("windows")) return "🪟";
    if(t.includes("network")||t.includes("packet")) return "📡";
    if(t.includes("audit")) return "📋";
    if(t.includes("pam")||t.includes("auth")) return "🔐";
    return "📄";
  };
  const fmt = ts => { try { return new Date(ts).toLocaleString([],{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit",second:"2-digit"}); } catch { return ts||""; } };
  const detail = e => {
    if(e.username&&e.sourceIp) return `${e.username} from ${e.sourceIp}`;
    if(e.username) return `user: ${e.username}`;
    if(e.sourceIp&&e.destIp) return `${e.sourceIp} → ${e.destIp}`;
    if(e.sourceIp) return `from ${e.sourceIp}`;
    if(e.command) return `cmd: ${e.command}`;
    if(e.processName) return e.processName;
    if(e.serviceName) return e.serviceName;
    if(e.computer) return e.computer;
    if(e.host) return e.host;
    return "";
  };

  return (
    <GlowCard style={{display:"flex",flexDirection:"column",gap:0,padding:0,overflow:"hidden"}}>
      {/* Header + filters */}
      <div style={{padding:"12px 14px",borderBottom:`1px solid ${C.panelBorder}`,display:"flex",gap:8,flexWrap:"wrap",alignItems:"center"}}>
        <Terminal size={15} color={C.accent}/>
        <span style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1}}>LOG LIST</span>
        <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10,marginRight:4}}>{filtered.length.toLocaleString()} / {events.length.toLocaleString()}</span>

        {/* Search */}
        <div style={{flex:1,minWidth:180,position:"relative"}}>
          <input value={search} onChange={e=>{setSearch(e.target.value);setPage(0);}}
            placeholder="Search message · user · IP · host · service · EventID..."
            style={{width:"100%",background:C.panel,border:`1px solid ${search?C.accent:C.panelBorder}`,
              color:C.text,padding:"4px 28px 4px 8px",fontFamily:"monospace",fontSize:10,outline:"none",borderRadius:3}}/>
          {search&&<button onClick={()=>{setSearch("");setPage(0);}} style={{position:"absolute",right:6,top:"50%",transform:"translateY(-50%)",background:"none",border:"none",color:C.textDim,cursor:"pointer",fontSize:12,lineHeight:1}}>✕</button>}
        </div>

        {/* Severity dropdown */}
        <select value={sevFilter} onChange={e=>{setSevFilter(e.target.value);setPage(0);}} style={{background:C.panel,border:`1px solid ${C.panelBorder}`,color:C.text,padding:"4px 8px",fontFamily:"monospace",fontSize:10,borderRadius:3,cursor:"pointer"}}>
          <option value="all">All Severity</option>
          <option value="critical">🔴 Critical</option>
          <option value="warning">🟡 Warning</option>
          <option value="error">🟠 Error</option>
          <option value="info">🔵 Info</option>
        </select>

        {/* Type dropdown */}
        <select value={typeFilter} onChange={e=>{setTypeFilter(e.target.value);setPage(0);}} style={{background:C.panel,border:`1px solid ${C.panelBorder}`,color:C.text,padding:"4px 8px",fontFamily:"monospace",fontSize:10,borderRadius:3,cursor:"pointer",maxWidth:160}}>
          <option value="all">All Types</option>
          {allTypes.map(t=><option key={t} value={t}>{LINUX_LABELS[t]||t}</option>)}
        </select>

        {/* Clear */}
        {(search||sevFilter!=="all"||typeFilter!=="all")&&(
          <button onClick={()=>{setSearch("");setSevFilter("all");setTypeFilter("all");setPage(0);}} style={{background:`${C.red}18`,border:`1px solid ${C.red}44`,color:C.red,padding:"4px 10px",fontFamily:"monospace",fontSize:10,borderRadius:3,cursor:"pointer"}}>✕ Clear</button>
        )}
      </div>

      {/* Table header */}
      <div style={{display:"grid",gridTemplateColumns:"140px 70px 120px 130px 1fr 70px",gap:0,padding:"5px 14px",borderBottom:`1px solid ${C.panelBorder}`,background:`${C.panelBorder}22`}}>
        {["TIMESTAMP","SEV","TYPE","USER / HOST","MESSAGE / DETAIL","SOURCE"].map(h=>(
          <span key={h} style={{color:C.textDim,fontFamily:"monospace",fontSize:9,letterSpacing:2}}>{h}</span>
        ))}
      </div>

      {/* Rows */}
      <div style={{overflowY:"auto",maxHeight:520}}>
        {page_data.length===0 && (
          <div style={{padding:"40px",textAlign:"center",color:C.textDim,fontFamily:"monospace",fontSize:12}}>
            {events.length===0 ? "Upload a log file to see entries" : "No results match your filters"}
          </div>
        )}
        {page_data.map((ev,i)=>(
          <div key={i}
            style={{display:"grid",gridTemplateColumns:"140px 70px 120px 130px 1fr 70px",gap:0,
              padding:"5px 14px",borderBottom:`1px solid ${C.panelBorder}22`,
              background:ev.severity==="critical"?`${C.red}08`:ev.severity==="warning"?`${C.orange}05`:"transparent",
              transition:"background .1s"}}
            onMouseEnter={e=>e.currentTarget.style.background=`${C.accent}07`}
            onMouseLeave={e=>e.currentTarget.style.background=ev.severity==="critical"?`${C.red}08`:ev.severity==="warning"?`${C.orange}05`:"transparent"}>
            <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{fmt(ev.timestamp)}</span>
            <span style={{display:"flex",alignItems:"center",gap:4}}>
              <span style={{fontSize:11}}>{icon(ev)}</span>
              <span style={{background:`${sC(ev.severity)}22`,color:sC(ev.severity),border:`1px solid ${sC(ev.severity)}44`,padding:"0 4px",fontSize:9,borderRadius:2}}>{ev.severity?.slice(0,4).toUpperCase()}</span>
            </span>
            <span style={{color:C.text,fontFamily:"monospace",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={ev.eventType}>{LINUX_LABELS[ev.eventType]||ev.eventType||"—"}</span>
            <span style={{color:C.accent,fontFamily:"monospace",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{ev.username||ev.computer||ev.host||"—"}</span>
            <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={ev.message||ev.raw}>
              {detail(ev) ? <span style={{color:C.text,marginRight:8}}>{detail(ev)}</span> : null}
              {(ev.message||ev.info||ev.raw||"").slice(0,120)}
            </span>
            <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{ev.sourceIp||ev.protocol||"—"}</span>
          </div>
        ))}
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div style={{padding:"8px 14px",borderTop:`1px solid ${C.panelBorder}`,display:"flex",gap:6,alignItems:"center",justifyContent:"space-between"}}>
          <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10}}>
            Showing {page*PAGE+1}–{Math.min((page+1)*PAGE,filtered.length)} of {filtered.length.toLocaleString()}
          </span>
          <div style={{display:"flex",gap:4}}>
            <button onClick={()=>setPage(0)} disabled={page===0} style={{background:"none",border:`1px solid ${C.panelBorder}`,color:page===0?C.textDim:C.accent,padding:"3px 8px",fontFamily:"monospace",fontSize:10,cursor:page===0?"default":"pointer",borderRadius:3}}>«</button>
            <button onClick={()=>setPage(p=>Math.max(0,p-1))} disabled={page===0} style={{background:"none",border:`1px solid ${C.panelBorder}`,color:page===0?C.textDim:C.accent,padding:"3px 8px",fontFamily:"monospace",fontSize:10,cursor:page===0?"default":"pointer",borderRadius:3}}>‹</button>
            {[...Array(Math.min(7,totalPages))].map((_,i)=>{
              const p = Math.max(0,Math.min(page-3,totalPages-7))+i;
              return <button key={p} onClick={()=>setPage(p)} style={{background:p===page?`${C.accent}22`:"none",border:`1px solid ${p===page?C.accent:C.panelBorder}`,color:p===page?C.accent:C.textDim,padding:"3px 8px",fontFamily:"monospace",fontSize:10,cursor:"pointer",borderRadius:3}}>{p+1}</button>;
            })}
            <button onClick={()=>setPage(p=>Math.min(totalPages-1,p+1))} disabled={page===totalPages-1} style={{background:"none",border:`1px solid ${C.panelBorder}`,color:page===totalPages-1?C.textDim:C.accent,padding:"3px 8px",fontFamily:"monospace",fontSize:10,cursor:page===totalPages-1?"default":"pointer",borderRadius:3}}>›</button>
            <button onClick={()=>setPage(totalPages-1)} disabled={page===totalPages-1} style={{background:"none",border:`1px solid ${C.panelBorder}`,color:page===totalPages-1?C.textDim:C.accent,padding:"3px 8px",fontFamily:"monospace",fontSize:10,cursor:page===totalPages-1?"default":"pointer",borderRadius:3}}>»</button>
          </div>
        </div>
      )}
    </GlowCard>
  );
}


function AlertsPanel({ alerts }) {
  const [filter, setFilter] = useState("all");
  const severities = ["all", "critical", "high", "medium", "low"];
  const filtered = filter === "all" ? alerts : alerts.filter(a => a.severity === filter);
  const icon = (sev) => sev === "critical" || sev === "high" ? "🔴" : sev === "medium" ? "🟡" : "🔵";
  return (
    <GlowCard style={{ height:"100%", display:"flex", flexDirection:"column" }}>
      <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", marginBottom:10 }}>
        <div style={{ display:"flex", alignItems:"center", gap:8 }}>
          <AlertTriangle size={16} color={C.red} />
          <span style={{ color:C.text, fontFamily:"monospace", fontSize:13, letterSpacing:1 }}>THREAT ALERTS</span>
          {alerts.filter(a => ["critical","high"].includes(a.severity)).length > 0 && (
            <span style={{ background:C.red, color:"#fff", borderRadius:99, padding:"1px 7px", fontSize:10, fontWeight:700 }}>
              {alerts.filter(a => ["critical","high"].includes(a.severity)).length}
            </span>
          )}
        </div>
      </div>
      <div style={{ display:"flex", gap:4, marginBottom:10, flexWrap:"wrap" }}>
        {severities.map(s => (
          <button key={s} onClick={() => setFilter(s)} style={{ background:filter===s?`${SEVERITY_COLORS[s]||C.accent}33`:"transparent", border:`1px solid ${filter===s?(SEVERITY_COLORS[s]||C.accent):C.panelBorder}`, color:filter===s?(SEVERITY_COLORS[s]||C.accent):C.textDim, borderRadius:3, padding:"2px 8px", cursor:"pointer", fontSize:10, fontFamily:"monospace", textTransform:"uppercase" }}>{s}</button>
        ))}
      </div>
      <div style={{ flex:1, overflowY:"auto", display:"flex", flexDirection:"column", gap:8, maxHeight:320 }}>
        {filtered.slice(0,30).map((alert, i) => (
          <div key={alert.id||i} style={{ background:`${SEVERITY_COLORS[alert.severity]||C.accent}11`, border:`1px solid ${SEVERITY_COLORS[alert.severity]||C.accent}44`, borderRadius:6, padding:10, borderLeft:`3px solid ${SEVERITY_COLORS[alert.severity]||C.accent}` }}>
            <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", marginBottom:4 }}>
              <div style={{ display:"flex", alignItems:"center", gap:6 }}>
                <span style={{ fontSize:12 }}>{icon(alert.severity)}</span>
                <span style={{ color:C.text, fontFamily:"monospace", fontSize:12, fontWeight:700 }}>{alert.name}</span>
              </div>
              <SeverityBadge severity={alert.severity} />
            </div>
            <div style={{ color:C.textDim, fontSize:11, fontFamily:"monospace", marginBottom:4 }}>{alert.description}</div>
            {alert.sourceIp && <div style={{ color:C.accent, fontSize:11, fontFamily:"monospace" }}>SRC: {alert.sourceIp}</div>}
            {alert.details && <div style={{ color:C.textDim, fontSize:10, fontFamily:"monospace", marginTop:2 }}>{Object.entries(alert.details).slice(0,3).map(([k,v])=>`${k}: ${Array.isArray(v)?v.join(","):v}`).join("  |  ")}</div>}
          </div>
        ))}
        {filtered.length === 0 && <div style={{ color:C.textDim, padding:20, textAlign:"center", fontFamily:"monospace" }}>{alerts.length===0?"No threats detected":"No alerts for this filter"}</div>}
      </div>
    </GlowCard>
  );
}

function TopIPsTable({ events }) {
  const rows = useMemo(() => {
    const map = {};
    for (const ev of events) {
      // Use sourceIp if available, otherwise computer name, otherwise username
      const key = ev.sourceIp || ev.computer || ev.username;
      if (!key || key === "unknown" || key === "-") continue;
      const type = ev.sourceIp ? "ip" : ev.computer ? "host" : "user";
      if (!map[key]) map[key] = { key, type, total:0, failures:0, suspicious:false, eventIds:new Set() };
      map[key].total++;
      if (["warning","error","critical"].includes(ev.severity)) map[key].failures++;
      if (ev.isSuspicious) map[key].suspicious = true;
      if (ev.eventId) map[key].eventIds.add(ev.eventId);
    }
    return Object.values(map).sort((a,b)=>b.total-a.total).slice(0,15);
  }, [events]);

  // Dynamic column label
  const hasIps   = rows.some(r=>r.type==="ip");
  const hasHosts = rows.some(r=>r.type==="host");
  const colLabel = hasIps ? "IP / Host / User" : hasHosts ? "Computer / User" : "User / Account";

  return (
    <GlowCard>
      <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:12 }}>
        <Globe size={16} color={C.accent} />
        <span style={{ color:C.text, fontFamily:"monospace", fontSize:13, letterSpacing:1 }}>TOP ACTORS</span>
      </div>
      <table style={{ width:"100%", borderCollapse:"collapse", fontFamily:"monospace", fontSize:12 }}>
        <thead><tr>{[colLabel,"Events","Failures","Risk"].map(h=>(
          <th key={h} style={{ color:C.textDim, textAlign:"left", padding:"4px 8px", borderBottom:`1px solid ${C.panelBorder}`, fontSize:10, textTransform:"uppercase", letterSpacing:1 }}>{h}</th>
        ))}</tr></thead>
        <tbody>
          {rows.map(row=>{
            const typeColor = row.type==="ip" ? C.accent : row.type==="host" ? C.green : C.purple;
            const typeIcon  = row.type==="ip" ? "🌐" : row.type==="host" ? "🖥" : "👤";
            return (
              <tr key={row.key} style={{ borderBottom:`1px solid ${C.panelBorder}44` }}>
                <td style={{ padding:"6px 8px", color:row.suspicious?C.red:typeColor }}>
                  <span style={{ marginRight:4, fontSize:10 }}>{typeIcon}</span>{row.key}
                </td>
                <td style={{ padding:"6px 8px", color:C.text }}>{row.total.toLocaleString()}</td>
                <td style={{ padding:"6px 8px", color:row.failures>0?C.orange:C.textDim }}>{row.failures.toLocaleString()}</td>
                <td style={{ padding:"6px 8px" }}>
                  {row.suspicious ? <SeverityBadge severity="critical"/> :
                   row.failures>10 ? <SeverityBadge severity="high"/> :
                   row.failures>2  ? <SeverityBadge severity="medium"/> :
                   <SeverityBadge severity="info"/>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {rows.length===0 && <div style={{ color:C.textDim, textAlign:"center", padding:20, fontFamily:"monospace" }}>No data</div>}
    </GlowCard>
  );
}

function TrafficChart({ events }) {
  const data = useMemo(() => {
    if (!events.length) return [];
    // Use actual event timestamps — auto-scale to fit all events
    let minT = Infinity, maxT = -Infinity;
    const ts = [];
    for (const e of events) {
      const t = new Date(e.timestamp).getTime();
      if (!isNaN(t) && t > 0) { ts.push(t); if(t<minT)minT=t; if(t>maxT)maxT=t; }
    }
    if (!ts.length) return [];
    const range = maxT - minT || 1;
    // Pick bucket size to get ~30 buckets
    const bucketMs = Math.max(Math.ceil(range / 30), 1000);
    const buckets = {};
    // Pre-create 30 buckets
    for (let i = 0; i <= 30; i++) {
      const t = minT + i * bucketMs;
      const d = new Date(t);
      const k = range > 86400000
        ? d.toLocaleDateString([], {month:"short",day:"numeric"})
        : range > 3600000
          ? d.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})
          : d.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"});
      buckets[t] = { time:k, total:0, errors:0, packets:0 };
    }
    for (const ev of events) {
      const t = new Date(ev.timestamp).getTime();
      if (isNaN(t)) continue;
      const bkt = minT + Math.floor((t - minT) / bucketMs) * bucketMs;
      const closest = Object.keys(buckets).map(Number).reduce((a,b) => Math.abs(b-bkt)<Math.abs(a-bkt)?b:a);
      if (buckets[closest]) {
        buckets[closest].total++;
        if (["warning","error","critical"].includes(ev.severity)) buckets[closest].errors++;
        if (ev.eventType==="network_packet") buckets[closest].packets++;
      }
    }
    return Object.values(buckets).filter(b => b.total > 0 || true).slice(0, 40);
  }, [events]);
  return (
    <GlowCard>
      <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:12 }}>
        <TrendingUp size={16} color={C.accent} />
        <span style={{ color:C.text, fontFamily:"monospace", fontSize:13, letterSpacing:1 }}>TRAFFIC TIMELINE</span>
      </div>
      <ResponsiveContainer width="100%" height={180}>
        <LineChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke={`${C.panelBorder}88`} />
          <XAxis dataKey="time" tick={{ fill:C.textDim, fontSize:10, fontFamily:"monospace" }} interval={4} />
          <YAxis tick={{ fill:C.textDim, fontSize:10, fontFamily:"monospace" }} />
          <Tooltip contentStyle={{ background:C.panel, border:`1px solid ${C.panelBorder}`, color:C.text, fontFamily:"monospace", fontSize:11 }} />
          <Line type="monotone" dataKey="total" stroke={C.accent} strokeWidth={2} dot={false} name="Total" />
          <Line type="monotone" dataKey="errors" stroke={C.red} strokeWidth={1.5} dot={false} name="Errors" />
          <Line type="monotone" dataKey="packets" stroke={C.green} strokeWidth={1.5} dot={false} strokeDasharray="3 3" name="Packets" />
          <Legend iconType="line" wrapperStyle={{ fontFamily:"monospace", fontSize:10, color:C.textDim }} />
        </LineChart>
      </ResponsiveContainer>
    </GlowCard>
  );
}

function ProtocolChart({ events }) {
  const data = useMemo(() => {
    const map = {};
    for (const ev of events) {
      const proto = ev.protocol || (ev.eventType==="web_request"?"HTTP":ev.eventType?.includes("ssh")?"SSH":null);
      if (proto) map[proto] = (map[proto]||0) + 1;
    }
    return Object.entries(map).map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value).slice(0,8);
  }, [events]);
  const COLORS = Object.values(PROTOCOL_COLORS);
  return (
    <GlowCard>
      <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:12 }}>
        <Network size={16} color={C.accent} />
        <span style={{ color:C.text, fontFamily:"monospace", fontSize:13, letterSpacing:1 }}>PROTOCOL DIST.</span>
      </div>
      {data.length > 0 ? (
        <div style={{ display:"flex", alignItems:"center", gap:12 }}>
          <ResponsiveContainer width="50%" height={160}>
            <PieChart>
              <Pie data={data} cx="50%" cy="50%" innerRadius={40} outerRadius={70} dataKey="value" strokeWidth={0}>
                {data.map((_,i)=><Cell key={i} fill={COLORS[i%COLORS.length]} />)}
              </Pie>
              <Tooltip contentStyle={{ background:C.panel, border:`1px solid ${C.panelBorder}`, color:C.text, fontFamily:"monospace", fontSize:11 }} />
            </PieChart>
          </ResponsiveContainer>
          <div style={{ flex:1 }}>
            {data.map((d,i)=>{
              const total = data.reduce((s,x)=>s+x.value,0);
              const pct = total > 0 ? Math.round((d.value/total)*100) : 0;
              return (
                <div key={d.name} style={{ display:"flex", alignItems:"center", gap:6, marginBottom:5 }}>
                  <span style={{ width:8, height:8, borderRadius:"50%", background:COLORS[i%COLORS.length], flexShrink:0 }} />
                  <span style={{ color:C.text, fontFamily:"monospace", fontSize:11, flex:1 }}>{d.name}</span>
                  <span style={{ color:COLORS[i%COLORS.length], fontFamily:"monospace", fontSize:11, fontWeight:700 }}>{pct}%</span>
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        <div style={{ color:C.textDim, textAlign:"center", padding:30, fontFamily:"monospace" }}>NO DATA</div>
      )}
    </GlowCard>
  );
}

function EventTypeChart({ events }) {
  const data = useMemo(() => {
    const map = {};
    for (const ev of events) { const t=(ev.eventType||"unknown").replace(/_/g," "); map[t]=(map[t]||0)+1; }
    return Object.entries(map).map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value).slice(0,8);
  }, [events]);
  return (
    <GlowCard>
      <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:12 }}>
        <Activity size={16} color={C.accent} />
        <span style={{ color:C.text, fontFamily:"monospace", fontSize:13, letterSpacing:1 }}>EVENT TYPES</span>
      </div>
      <ResponsiveContainer width="100%" height={180}>
        <BarChart data={data} layout="vertical">
          <CartesianGrid strokeDasharray="3 3" stroke={`${C.panelBorder}88`} horizontal={false} />
          <XAxis type="number" tick={{ fill:C.textDim, fontSize:10, fontFamily:"monospace" }} />
          <YAxis type="category" dataKey="name" tick={{ fill:C.textDim, fontSize:10, fontFamily:"monospace" }} width={110} />
          <Tooltip contentStyle={{ background:C.panel, border:`1px solid ${C.panelBorder}`, color:C.text, fontFamily:"monospace", fontSize:11 }} />
          <Bar dataKey="value" fill={C.accent} radius={[0,3,3,0]}>
            {data.map((_,i)=><Cell key={i} fill={[C.accent,C.green,C.purple,C.yellow,C.orange,C.red][i%6]} />)}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </GlowCard>
  );
}

function NetworkGraph({ events }) {
  const svgRef = useRef(null);
  const [tooltip, setTooltip] = useState(null);
  const graphData = useMemo(() => {
    const nodes = new Map(); const edges = new Map();
    const privCache={};
    const isPrivate = ip => { if(!ip) return false; if(ip in privCache) return privCache[ip]; return privCache[ip]=/^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^127\./.test(ip); };
    for (const ev of events.slice(0,500)) {
      // Use IP, or fall back to computer name, or username as node identifier
      const src = ev.sourceIp || (ev.computer ? "HOST:"+ev.computer : null) || (ev.username ? "USER:"+ev.username : null);
      const dst = ev.destIp || (ev.eventType==="web_request"?"server":null) || (ev.computer && ev.sourceIp ? "HOST:"+ev.computer : null);
      if (!src) continue;
      if (!nodes.has(src)) nodes.set(src,{id:src,type:isPrivate(src)?"internal":"external",count:0,suspicious:false});
      nodes.get(src).count++;
      if (ev.isSuspicious||ev.severity==="critical") nodes.get(src).suspicious=true;
      if (dst) {
        if (!nodes.has(dst)) nodes.set(dst,{id:dst,type:dst==="server"?"server":(isPrivate(dst)?"internal":"external"),count:0,suspicious:false});
        const ek=`${src}|${dst}`;
        if (!edges.has(ek)) edges.set(ek,{source:src,target:dst,count:0,suspicious:false});
        const e=edges.get(ek); e.count++; if (ev.isSuspicious) e.suspicious=true;
      }
    }
    return {nodes:[...nodes.values()],edges:[...edges.values()]};
  },[events]);

  useEffect(()=>{
    if (!svgRef.current||graphData.nodes.length===0) return;
    const w=svgRef.current.clientWidth||400; const h=260; const cx=w/2,cy=h/2;
    const posMap={};
    const servers=graphData.nodes.filter(n=>n.type==="server");
    const internals=graphData.nodes.filter(n=>n.type==="internal");
    const externals=graphData.nodes.filter(n=>n.type==="external");
    servers.forEach(n=>{posMap[n.id]={x:cx,y:cy};});
    internals.forEach((n,i)=>{const a=(i/Math.max(internals.length,1))*Math.PI*2;posMap[n.id]={x:cx+70*Math.cos(a),y:cy+70*Math.sin(a)};});
    externals.forEach((n,i)=>{const a=(i/Math.max(externals.length,1))*Math.PI*2+0.3;posMap[n.id]={x:cx+140*Math.cos(a),y:cy+100*Math.sin(a)};});
    if (servers.length===0) graphData.nodes.forEach((n,i)=>{const a=(i/Math.max(graphData.nodes.length,1))*Math.PI*2;const r=n.type==="internal"?70:130;posMap[n.id]={x:cx+r*Math.cos(a),y:cy+r*Math.sin(a)};});
    const svg=svgRef.current; svg.innerHTML=""; svg.setAttribute("viewBox",`0 0 ${w} ${h}`);
    for (const e of graphData.edges.slice(0,50)) {
      const sp=posMap[e.source],tp=posMap[e.target]; if(!sp||!tp) continue;
      const line=document.createElementNS("http://www.w3.org/2000/svg","line");
      line.setAttribute("x1",sp.x);line.setAttribute("y1",sp.y);line.setAttribute("x2",tp.x);line.setAttribute("y2",tp.y);
      line.setAttribute("stroke",e.suspicious?C.red:`${C.accent}44`);line.setAttribute("stroke-width",Math.min(e.count/5+0.5,3));
      svg.appendChild(line);
    }
    for (const n of graphData.nodes) {
      const p=posMap[n.id]; if(!p) continue;
      const g=document.createElementNS("http://www.w3.org/2000/svg","g"); g.style.cursor="pointer";
      const r=n.type==="server"?12:7;
      const color=n.suspicious?C.red:n.type==="server"?C.purple:n.type==="internal"?C.green:C.accent;
      if (n.suspicious) { const ring=document.createElementNS("http://www.w3.org/2000/svg","circle"); ring.setAttribute("cx",p.x);ring.setAttribute("cy",p.y);ring.setAttribute("r",r+4);ring.setAttribute("fill","none");ring.setAttribute("stroke",C.red);ring.setAttribute("stroke-width","1");ring.setAttribute("opacity","0.5");svg.appendChild(ring); }
      const circle=document.createElementNS("http://www.w3.org/2000/svg","circle"); circle.setAttribute("cx",p.x);circle.setAttribute("cy",p.y);circle.setAttribute("r",r);circle.setAttribute("fill",`${color}33`);circle.setAttribute("stroke",color);circle.setAttribute("stroke-width","1.5");g.appendChild(circle);
      if (n.type==="server"||n.count>5) { const label=document.createElementNS("http://www.w3.org/2000/svg","text"); label.setAttribute("x",p.x);label.setAttribute("y",p.y+r+12);label.setAttribute("text-anchor","middle");label.setAttribute("fill",color);label.setAttribute("font-size","9");label.setAttribute("font-family","monospace");label.textContent=n.id.length>15?n.id.slice(0,13)+"…":n.id;g.appendChild(label); }
      g.addEventListener("mouseenter",()=>setTooltip({x:p.x,y:p.y-r-5,node:n}));
      g.addEventListener("mouseleave",()=>setTooltip(null));
      svg.appendChild(g);
    }
  },[graphData]);

  return (
    <GlowCard style={{ position:"relative" }}>
      <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:8 }}>
        <Network size={16} color={C.accent} />
        <span style={{ color:C.text, fontFamily:"monospace", fontSize:13, letterSpacing:1 }}>NETWORK GRAPH</span>
        <span style={{ color:C.textDim, fontSize:10, fontFamily:"monospace" }}>({graphData.nodes.length} nodes, {graphData.edges.length} edges)</span>
      </div>
      <div style={{ display:"flex", gap:16, marginBottom:6 }}>
        {[["Server",C.purple],["Internal",C.green],["External",C.accent],["Suspicious",C.red]].map(([l,c])=>(
          <span key={l} style={{ display:"flex", alignItems:"center", gap:4, fontSize:10, fontFamily:"monospace", color:C.textDim }}>
            <span style={{ width:8, height:8, borderRadius:"50%", background:c }} />{l}
          </span>
        ))}
      </div>
      <div style={{ position:"relative" }}>
        <svg ref={svgRef} style={{ width:"100%", height:260, display:"block" }} />
        {graphData.nodes.length===0&&<div style={{ position:"absolute", inset:0, display:"flex", alignItems:"center", justifyContent:"center", color:C.textDim, fontFamily:"monospace", fontSize:12 }}>Load data to see network graph</div>}
        {tooltip&&<div style={{ position:"absolute", left:tooltip.x, top:tooltip.y, transform:"translateX(-50%)", background:C.panel, border:`1px solid ${C.panelBorder}`, borderRadius:4, padding:"6px 10px", fontFamily:"monospace", fontSize:10, color:C.text, pointerEvents:"none", zIndex:10 }}>
          <div style={{ color:C.accent }}>{tooltip.node.id}</div>
          <div style={{ color:C.textDim }}>Type: {tooltip.node.type}</div>
          <div style={{ color:C.textDim }}>Events: {tooltip.node.count}</div>
          {tooltip.node.suspicious&&<div style={{ color:C.red }}>⚠ SUSPICIOUS</div>}
        </div>}
      </div>
    </GlowCard>
  );
}

const WIN_CATEGORIES = {
  "Logon & Authentication": {
    color: "#00d4ff", icon: "🔐",
    types: ["windows_logon","windows_logon_fail","windows_logon_explicit","windows_logoff",
            "windows_kerberos_tgt","windows_kerberos_service","windows_kerberos_fail",
            "windows_ntlm_fail","windows_session_reconnect","windows_session_disconnect"],
    ids: [4624,4625,4634,4647,4648,4768,4769,4771,4776,4778,4779],
    desc: "User logons, logoffs, failed logins, Kerberos/NTLM auth"
  },
  "Process Execution": {
    color: "#00ff88", icon: "⚙️",
    types: ["windows_process_create","windows_process_exit"],
    ids: [4688,4689],
    desc: "Programs launched and terminated"
  },
  "Account Management": {
    color: "#aa44ff", icon: "👤",
    types: ["windows_account_create","windows_account_enable","windows_account_disable",
            "windows_account_delete","windows_account_lockout","windows_pw_change",
            "windows_pw_reset","windows_group_member_add"],
    ids: [4720,4722,4723,4724,4725,4726,4728,4732,4740,4756],
    desc: "User/group creation, deletion, password changes, lockouts"
  },
  "Privilege & Policy": {
    color: "#ff8800", icon: "🛡",
    types: ["windows_special_priv","windows_priv_use","windows_policy_change"],
    ids: [4672,4673,4674,4719],
    desc: "Privilege assignment, security policy modifications"
  },
  "Scheduled Tasks": {
    color: "#ffcc00", icon: "📅",
    types: ["windows_task_create","windows_task_delete","windows_task_update"],
    ids: [4698,4699,4700,4702],
    desc: "Task creation, deletion and modification"
  },
  "Services": {
    color: "#44ffcc", icon: "🔧",
    types: ["windows_service_install","windows_service_state","windows_service_change","windows_service_crash"],
    ids: [7034,7036,7040,7045],
    desc: "Service installs, state changes, crashes"
  },
  "Object & File Access": {
    color: "#ff44aa", icon: "📁",
    types: ["windows_file_access","windows_object_access","windows_share_access","windows_share_check"],
    ids: [4656,4663,5140,5145],
    desc: "File reads/writes, object handles, network share access"
  },
  "Registry Changes": {
    color: "#80cbc4", icon: "🗝",
    types: ["windows_registry_change"],
    ids: [4657],
    desc: "Registry key reads and modifications"
  },
  "Firewall & Network": {
    color: "#f06292", icon: "🌐",
    types: ["windows_fw_allow","windows_fw_block","windows_fw_rule_add","windows_fw_rule_change","windows_fw_setting_change"],
    ids: [4946,4947,4950,5152,5156,5157,5158],
    desc: "Firewall connections allowed/blocked, rule changes"
  },
  "Audit & System": {
    color: "#ff3355", icon: "⚠️",
    types: ["windows_log_clear","windows_shutdown"],
    ids: [1100,1102],
    desc: "Log cleared, system shutdown/startup"
  },
  "Other Windows Events": {
    color: "#546e7a", icon: "📋",
    types: ["windows_event"],
    ids: [],
    desc: "All other recorded Windows activities"
  },
};

function WindowsActivityTab({ events, alerts }) {
  const [view,       setView]       = useState("summary");
  const [search,     setSearch]     = useState("");
  const [sevFilter,  setSevFilter]  = useState("all");
  const [catFilter,  setCatFilter]  = useState("all");
  const [expandedId, setExpandedId] = useState(null);

  // ── All Windows events ──────────────────────────────────────
  const winEvents = useMemo(() =>
    events.filter(e => e.protocol==="WINDOWS"||e.protocol==="WINSEC"||e.eventId)
  , [events]);

  // ── Plain-English description per EventID ───────────────────
  const ES = {
    4624:  e=>`🔓 "${e.username||"unknown"}" logged ON to "${e.computer||"PC"}"`,
    4625:  e=>`🚫 FAILED login for "${e.username||"unknown"}" on "${e.computer||"PC"}"${e.sourceIp?" from "+e.sourceIp:""}`,
    4634:  e=>`🔒 "${e.username||"unknown"}" logged OFF from "${e.computer||"PC"}"`,
    4647:  e=>`🔒 "${e.username||"unknown"}" initiated logoff on "${e.computer||"PC"}"`,
    4648:  e=>`⚠️ Explicit credential logon — "${e.username||"unknown"}" on "${e.computer||"PC"}"`,
    4672:  e=>`👑 Special privileges assigned to "${e.username||"unknown"}"`,
    4673:  e=>`🔑 Privileged service called by "${e.username||"unknown"}"`,
    4688:  e=>`▶️ Process started: "${e.processName||"?"}" by "${e.username||"SYSTEM"}" on "${e.computer||"PC"}"`,
    4689:  e=>`⏹ Process ended: "${e.processName||"?"}" on "${e.computer||"PC"}"`,
    4698:  e=>`📅 Scheduled task CREATED by "${e.username||"?"}" on "${e.computer||"PC"}"`,
    4699:  e=>`📅 Scheduled task DELETED by "${e.username||"?"}"`,
    4700:  e=>`📅 Scheduled task ENABLED on "${e.computer||"PC"}"`,
    4702:  e=>`📅 Scheduled task UPDATED by "${e.username||"?"}"`,
    4719:  e=>`🚨 SECURITY POLICY CHANGED on "${e.computer||"PC"}" by "${e.username||"?"}"`,
    4720:  e=>`👤 User account CREATED: "${e.username||"?"}"`,
    4722:  e=>`✅ User account ENABLED: "${e.username||"?"}"`,
    4723:  e=>`🔑 "${e.username||"?"}" changed own password`,
    4724:  e=>`🔑 Password RESET for "${e.username||"?"}"`,
    4725:  e=>`❌ User account DISABLED: "${e.username||"?"}"`,
    4726:  e=>`🗑 User account DELETED: "${e.username||"?"}"`,
    4728:  e=>`➕ User added to security group`,
    4732:  e=>`➕ User added to local Administrators group`,
    4740:  e=>`🔐 Account LOCKED OUT: "${e.username||"?"}" on "${e.computer||"PC"}"`,
    4756:  e=>`➕ User added to universal security group`,
    4768:  e=>`🎟 Kerberos TGT requested by "${e.username||"?"}"`,
    4769:  e=>`🎟 Kerberos service ticket by "${e.username||"?"}"`,
    4771:  e=>`🚫 Kerberos pre-auth FAILED for "${e.username||"?"}"`,
    4776:  e=>`🚫 NTLM auth FAILED for "${e.username||"?"}"`,
    4778:  e=>`🖥 Session RECONNECTED for "${e.username||"?"}"`,
    4779:  e=>`🖥 Session DISCONNECTED for "${e.username||"?"}"`,
    4657:  e=>`🗝 Registry key MODIFIED by "${e.username||"?"}" on "${e.computer||"PC"}"`,
    4663:  e=>`📁 File/object ACCESSED by "${e.username||"?"}"`,
    4656:  e=>`📁 Object handle opened by "${e.username||"?"}"`,
    4946:  e=>`🌐 Firewall RULE ADDED on "${e.computer||"PC"}"`,
    4947:  e=>`🌐 Firewall RULE CHANGED on "${e.computer||"PC"}"`,
    4950:  e=>`🌐 Firewall SETTING CHANGED on "${e.computer||"PC"}"`,
    5140:  e=>`📂 Network share accessed on "${e.computer||"PC"}"`,
    5145:  e=>`📂 Share object access check on "${e.computer||"PC"}"`,
    5152:  e=>`🚫 FIREWALL BLOCKED packet${e.sourceIp?" from "+e.sourceIp:""} on "${e.computer||"PC"}"`,
    5156:  e=>`✅ Firewall ALLOWED connection${e.sourceIp?" from "+e.sourceIp:""} on "${e.computer||"PC"}"`,
    5157:  e=>`🚫 FIREWALL BLOCKED connection${e.sourceIp?" from "+e.sourceIp:""} on "${e.computer||"PC"}"`,
    7034:  e=>`💥 SERVICE CRASHED on "${e.computer||"PC"}"`,
    7036:  e=>`🔧 Service state changed on "${e.computer||"PC"}"`,
    7040:  e=>`🔧 Service start type CHANGED on "${e.computer||"PC"}"`,
    7045:  e=>`⚠️ NEW SERVICE INSTALLED on "${e.computer||"PC"}" by "${e.username||"?"}"`,
    1100:  e=>`🔴 Event log service SHUT DOWN on "${e.computer||"PC"}"`,
    1102:  e=>`🚨 AUDIT LOG CLEARED on "${e.computer||"PC"}" by "${e.username||"?"}"`,
  };
  const sentence = e => { const f=ES[e.eventId]; return f?f(e):`📋 EventID ${e.eventId||"?"} on "${e.computer||"PC"}"${e.username?" — "+e.username:""}`; };

  // ── Category map ────────────────────────────────────────────
  const CAT_MAP = {
    "Logon & Auth":    { icon:"🔐", color:"#00d4ff", ids:[4624,4625,4634,4647,4648,4768,4769,4771,4776,4778,4779] },
    "Process Exec":    { icon:"⚙️", color:"#00ff88", ids:[4688,4689] },
    "Account Mgmt":    { icon:"👤", color:"#aa44ff", ids:[4720,4722,4723,4724,4725,4726,4728,4732,4740,4756] },
    "Privilege":       { icon:"🛡", color:"#ff8800", ids:[4672,4673,4674,4719] },
    "Scheduled Tasks": { icon:"📅", color:"#ffcc00", ids:[4698,4699,4700,4702] },
    "Services":        { icon:"🔧", color:"#44ffcc", ids:[7034,7036,7040,7045] },
    "File Access":     { icon:"📁", color:"#ff44aa", ids:[4656,4663,5140,5145] },
    "Registry":        { icon:"🗝", color:"#80cbc4", ids:[4657] },
    "Firewall/Net":    { icon:"🌐", color:"#f06292", ids:[4946,4947,4950,5152,5156,5157,5158] },
    "Audit/System":    { icon:"⚠️", color:"#ff3355", ids:[1100,1102] },
  };
  const getCat = id => Object.entries(CAT_MAP).find(([,c])=>c.ids.includes(id)) || ["Other",{icon:"📋",color:"#546e7a",ids:[]}];

  const sC = s => ({critical:C.red,warning:C.orange,error:C.red,info:C.accent,high:C.orange}[s]||C.textDim);
  const fmt = ts => { try { return new Date(ts).toLocaleString([],{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit",second:"2-digit"}); } catch { return ""; } };
  const fmtDate = ts => { try { return new Date(ts).toLocaleDateString([],{weekday:"short",month:"short",day:"numeric",year:"numeric"}); } catch { return ""; } };

  // ── Pre-computed summary (memoized once, fast) ──────────────
  const S = useMemo(() => {
    const byId={}, byUser={}, byProcess={};
    winEvents.forEach(e => {
      if (e.eventId) {
        if (!byId[e.eventId]) byId[e.eventId]={id:e.eventId,count:0,ev:e,sev:e.severity};
        byId[e.eventId].count++;
      }
      const u = e.username||e.computer||"SYSTEM";
      if (!byUser[u]) byUser[u]={name:u,total:0,evts:[],sus:false};
      byUser[u].total++; byUser[u].evts.push(e);
      if (e.isSuspicious) byUser[u].sus=true;
      if (e.processName) {
        if (!byProcess[e.processName]) byProcess[e.processName]={name:e.processName,count:0,users:new Set(),sus:false};
        byProcess[e.processName].count++;
        if (e.username) byProcess[e.processName].users.add(e.username);
        if (e.isSuspicious) byProcess[e.processName].sus=true;
      }
    });
    return {
      byId:      Object.values(byId).sort((a,b)=>b.count-a.count),
      byUser:    Object.values(byUser).sort((a,b)=>b.total-a.total).slice(0,30),
      byProcess: Object.values(byProcess).sort((a,b)=>b.count-a.count),
      // Single pass for all counts
      ...(() => {
        const fails=[],lockouts=[],cleared=[],policy=[],services=[],tasks=[],suspProc=[],fwBlock=[];
        const catCounts=Object.fromEntries(Object.keys(CAT_MAP).map(k=>[k,0]));
        for (const e of winEvents) {
          const id=e.eventId;
          if(id===4625||id===4771||id===4776) fails.push(e);
          if(id===4740) lockouts.push(e);
          if(id===1102) cleared.push(e);
          if(id===4719) policy.push(e);
          if(id===7045) services.push(e);
          if(id===4698) tasks.push(e);
          if(id===4688&&e.isSuspicious) suspProc.push(e);
          if(id===5152||id===5157) fwBlock.push(e);
          for(const [n,c] of Object.entries(CAT_MAP)) { if(c.ids.includes(id)){catCounts[n]++;break;} }
        }
        return {fails,lockouts,cleared,policy,services,tasks,suspProc,fwBlock,catCounts};
      })(),
    };
  }, [winEvents]);

  // ── Filtered event list (search + sev + cat) — virtualized ─
  const filtered = useMemo(() => {
    let base = winEvents;
    if (sevFilter !== "all") base = base.filter(e=>e.severity===sevFilter);
    if (catFilter !== "all") {
      const cat = CAT_MAP[catFilter];
      if (cat) base = base.filter(e=>cat.ids.includes(e.eventId));
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      base = base.filter(e=>
        String(e.eventId||"").includes(q) ||
        (e.username||"").toLowerCase().includes(q) ||
        (e.computer||"").toLowerCase().includes(q) ||
        (e.processName||"").toLowerCase().includes(q) ||
        (e.severity||"").includes(q) ||
        sentence(e).toLowerCase().includes(q)
      );
    }
    return base;
  }, [winEvents, search, sevFilter, catFilter]);

  if (!winEvents.length) return (
    <GlowCard style={{textAlign:"center",padding:60}}>
      <div style={{fontSize:48,marginBottom:16}}>🪟</div>
      <div style={{color:C.accent,fontFamily:"monospace",fontSize:16,letterSpacing:2}}>NO WINDOWS EVENTS</div>
      <div style={{color:C.textDim,fontFamily:"monospace",fontSize:12,marginTop:8}}>Upload a .evtx file to analyze every activity</div>
    </GlowCard>
  );

  const views = ["summary","timeline","by user","by process"];

  return (
    <div style={{display:"flex",flexDirection:"column",gap:10}}>

      {/* ── Top bar: view tabs + search + filters ──────────── */}
      <div style={{display:"flex",gap:8,flexWrap:"wrap",alignItems:"center"}}>
        {/* View tabs */}
        {views.map(v=>{
          const key = v.replace(" ","");
          return (
            <button key={v} onClick={()=>setView(key)} style={{
              background: view===key?`${C.accent}22`:"transparent",
              border:`1px solid ${view===key?C.accent:C.panelBorder}`,
              color:view===key?C.accent:C.textDim,
              padding:"5px 14px",cursor:"pointer",fontFamily:"monospace",
              fontSize:10,textTransform:"uppercase",letterSpacing:2,borderRadius:4,transition:"all .15s"
            }}>{v}</button>
          );
        })}
        <div style={{flex:1,minWidth:200,position:"relative"}}>
          <input
            value={search} onChange={e=>setSearch(e.target.value)}
            placeholder="🔍  Search EventID · user · computer · process · keyword..."
            style={{width:"100%",background:C.panel,border:`1px solid ${search?C.accent:C.panelBorder}`,
              color:C.text,padding:"5px 10px",fontFamily:"monospace",fontSize:11,outline:"none",
              borderRadius:4,transition:"border-color .15s"}}
          />
          {search && <button onClick={()=>setSearch("")} style={{position:"absolute",right:6,top:"50%",transform:"translateY(-50%)",background:"none",border:"none",color:C.textDim,cursor:"pointer",fontSize:14}}>✕</button>}
        </div>
        {/* Severity filter */}
        <select value={sevFilter} onChange={e=>setSevFilter(e.target.value)} style={{
          background:C.panel,border:`1px solid ${C.panelBorder}`,color:C.text,
          padding:"5px 8px",fontFamily:"monospace",fontSize:10,borderRadius:4,cursor:"pointer"
        }}>
          <option value="all">ALL SEVERITY</option>
          <option value="critical">🔴 CRITICAL</option>
          <option value="warning">🟡 WARNING</option>
          <option value="error">🟠 ERROR</option>
          <option value="info">🔵 INFO</option>
        </select>
        {/* Category filter */}
        <select value={catFilter} onChange={e=>setCatFilter(e.target.value)} style={{
          background:C.panel,border:`1px solid ${C.panelBorder}`,color:C.text,
          padding:"5px 8px",fontFamily:"monospace",fontSize:10,borderRadius:4,cursor:"pointer"
        }}>
          <option value="all">ALL CATEGORIES</option>
          {Object.entries(CAT_MAP).map(([n,c])=>(
            <option key={n} value={n}>{c.icon} {n}</option>
          ))}
        </select>
        <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10,whiteSpace:"nowrap"}}>
          {filtered.length.toLocaleString()} / {winEvents.length.toLocaleString()} events
        </span>
      </div>

      {/* ── Category cards (always visible, clickable filter) ─ */}
      <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fill,minmax(160px,1fr))",gap:8}}>
        {Object.entries(CAT_MAP).map(([name,cat])=>{
          const cnt = S.catCounts[name]||0;
          if (!cnt) return null;
          const active = catFilter===name;
          return (
            <div key={name} onClick={()=>setCatFilter(active?"all":name)} style={{
              background:active?`${cat.color}22`:`${cat.color}08`,
              border:`1px solid ${active?cat.color:cat.color+"44"}`,
              borderLeft:`3px solid ${cat.color}`,
              borderRadius:6,padding:"10px 12px",cursor:"pointer",transition:"all .15s",
            }}>
              <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",marginBottom:4}}>
                <span style={{fontSize:18}}>{cat.icon}</span>
                <span style={{color:cat.color,fontFamily:"monospace",fontSize:18,fontWeight:700}}>{cnt.toLocaleString()}</span>
              </div>
              <div style={{color:C.text,fontFamily:"monospace",fontSize:10,letterSpacing:1}}>{name}</div>
              {active && <div style={{color:cat.color,fontFamily:"monospace",fontSize:9,marginTop:2}}>● FILTERING</div>}
            </div>
          );
        })}
        {/* Clear filters button */}
        {(catFilter!=="all"||sevFilter!=="all"||search) && (
          <div onClick={()=>{setCatFilter("all");setSevFilter("all");setSearch("");}} style={{
            background:"rgba(255,51,85,.08)",border:"1px solid rgba(255,51,85,.3)",
            borderLeft:`3px solid ${C.red}`,borderRadius:6,padding:"10px 12px",
            cursor:"pointer",display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center"
          }}>
            <span style={{fontSize:18}}>✕</span>
            <span style={{color:C.red,fontFamily:"monospace",fontSize:10,marginTop:4}}>CLEAR FILTERS</span>
          </div>
        )}
      </div>

      {/* ════ SUMMARY VIEW ════ */}
      {view==="summary" && (
        <div style={{display:"flex",flexDirection:"column",gap:10}}>
          {/* Key findings */}
          <GlowCard>
            <div style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1,marginBottom:12}}>▸ KEY FINDINGS — WHAT HAPPENED ON THIS PC</div>
            <div style={{display:"flex",flexDirection:"column",gap:6}}>
              {[
                S.cleared.length>0   && {s:"critical",t:`🚨 Audit logs CLEARED ${S.cleared.length} time(s) — potential evidence tampering on "${S.cleared[0]?.computer||"PC"}"`},
                S.policy.length>0    && {s:"critical",t:`🚨 Security policy MODIFIED ${S.policy.length} time(s)`},
                S.lockouts.length>0  && {s:"warning", t:`🔐 ${S.lockouts.length} account lockout(s) — possible brute-force`},
                S.fails.length>0     && {s:"warning", t:`🚫 ${S.fails.length} failed login attempt(s) recorded`},
                S.services.length>0  && {s:"warning", t:`⚠️ ${S.services.length} new service(s) installed — review for persistence`},
                S.tasks.length>0     && {s:"warning", t:`📅 ${S.tasks.length} scheduled task(s) created`},
                S.suspProc.length>0  && {s:"warning", t:`⚙️ ${S.suspProc.length} suspicious process(es): ${[...new Set(S.suspProc.map(e=>e.processName).filter(Boolean))].slice(0,4).join(", ")}`},
                S.fwBlock.length>0   && {s:"info",    t:`🌐 Firewall blocked ${S.fwBlock.length} connection(s)`},
                S.byUser.length>0    && {s:"info",    t:`👤 ${S.byUser.length} unique users/accounts recorded`},
                (S.byId.find(x=>x.id===4624)?.count||0)>0 && {s:"info",t:`🔓 ${S.byId.find(x=>x.id===4624)?.count||0} successful logon(s)`},
                S.byProcess.length>0 && {s:"info",    t:`▶️ ${S.byProcess.length} unique processes executed — most run: ${S.byProcess[0]?.name}`},
              ].filter(Boolean).map((f,i)=>(
                <div key={i} style={{display:"flex",gap:10,padding:"8px 12px",
                  background:`${sC(f.s)}18`,border:`1px solid ${sC(f.s)}33`,
                  borderRadius:4,borderLeft:`3px solid ${sC(f.s)}`}}>
                  <span style={{color:C.text,fontFamily:"monospace",fontSize:12}}>{f.t}</span>
                </div>
              ))}
            </div>
          </GlowCard>
          {/* All EventIDs explained */}
          <GlowCard>
            <div style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1,marginBottom:12}}>▸ EVERY ACTIVITY TYPE RECORDED</div>
            <div style={{overflowY:"auto",maxHeight:480}}>
              {S.byId.map(({id,count,ev,sev})=>{
                const [catName,cat] = getCat(id);
                const isOpen = expandedId===id;
                return (
                  <div key={id} style={{borderBottom:`1px solid ${C.panelBorder}33`}}>
                    <div onClick={()=>setExpandedId(isOpen?null:id)}
                      style={{display:"flex",alignItems:"center",gap:12,padding:"10px 4px",cursor:"pointer"}}
                      onMouseEnter={e=>e.currentTarget.style.background=`${C.accent}08`}
                      onMouseLeave={e=>e.currentTarget.style.background=""}>
                      <span style={{background:`${cat.color}22`,border:`1px solid ${cat.color}55`,
                        color:cat.color,padding:"2px 7px",fontFamily:"monospace",fontSize:11,
                        borderRadius:3,flexShrink:0,minWidth:50,textAlign:"center"}}>{id}</span>
                      <span style={{fontSize:12}}>{cat.icon}</span>
                      <div style={{flex:1}}>
                        <div style={{color:C.text,fontFamily:"monospace",fontSize:12}}>{sentence(ev)}</div>
                        <div style={{color:C.textDim,fontFamily:"monospace",fontSize:10,marginTop:2}}>{catName} · {fmt(ev.timestamp)}</div>
                      </div>
                      <span style={{color:cat.color,fontFamily:"monospace",fontSize:20,fontWeight:700,flexShrink:0}}>{count.toLocaleString()}</span>
                      <span style={{background:`${sC(sev)}18`,border:`1px solid ${sC(sev)}44`,
                        color:sC(sev),padding:"1px 5px",fontSize:9,borderRadius:2,flexShrink:0}}>{sev?.toUpperCase()}</span>
                      <span style={{color:C.textDim,fontSize:12}}>{isOpen?"▲":"▼"}</span>
                    </div>
                    {/* Expanded: show recent examples */}
                    {isOpen && (
                      <div style={{background:`${cat.color}06`,borderTop:`1px solid ${cat.color}22`,padding:"8px 16px",marginBottom:4}}>
                        <div style={{color:cat.color,fontFamily:"monospace",fontSize:10,letterSpacing:1,marginBottom:6}}>RECENT OCCURRENCES</div>
                        {winEvents.filter(e=>e.eventId===id).slice(0,8).map((e,i)=>(
                          <div key={i} style={{display:"flex",gap:10,padding:"3px 0",borderBottom:`1px solid ${C.panelBorder}22`,fontFamily:"monospace",fontSize:10}}>
                            <span style={{color:C.textDim,flexShrink:0,width:140}}>{fmt(e.timestamp)}</span>
                            <span style={{color:e.username?C.accent:C.textDim,flexShrink:0,width:120}}>{e.username||e.computer||"SYSTEM"}</span>
                            <span style={{color:C.textDim,flex:1}}>{e.processName?"Process: "+e.processName:e.sourceIp?"From: "+e.sourceIp:sentence(e).replace(/^[^\s]+\s/,"").slice(0,80)}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </GlowCard>
        </div>
      )}

      {/* ════ TIMELINE VIEW ════ */}
      {view==="timeline" && (
        <GlowCard>
          <div style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1,marginBottom:12}}>
            ▸ CHRONOLOGICAL LOG &nbsp;<span style={{color:C.textDim,fontSize:10}}>({filtered.length.toLocaleString()} events)</span>
          </div>
          <div style={{overflowY:"auto",maxHeight:700}}>
            {(()=>{
              const byDate={};
              filtered.forEach(e=>{
                const d=fmtDate(e.timestamp);
                if(!byDate[d]) byDate[d]=[];
                byDate[d].push(e);
              });
              return Object.entries(byDate).map(([date,evts])=>(
                <div key={date} style={{marginBottom:14}}>
                  <div style={{color:C.accent,fontFamily:"monospace",fontSize:11,letterSpacing:2,
                    padding:"6px 0",borderBottom:`1px solid ${C.panelBorder}`,marginBottom:6,
                    display:"flex",alignItems:"center",gap:10,position:"sticky",top:0,background:C.panel}}>
                    <span>📆 {date}</span>
                    <span style={{color:C.textDim,fontSize:10}}>— {evts.length} events</span>
                  </div>
                  {evts.slice(0,100).map((ev,i)=>{
                    const [,cat]=getCat(ev.eventId);
                    return (
                      <div key={i} style={{display:"flex",gap:10,padding:"4px 0",
                        borderBottom:`1px solid ${C.panelBorder}22`,alignItems:"center"}}>
                        <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10,flexShrink:0,width:72}}>
                          {(()=>{try{return new Date(ev.timestamp).toLocaleTimeString();}catch{return "";}})()}
                        </span>
                        <span style={{background:`${cat.color}22`,color:cat.color,
                          border:`1px solid ${cat.color}44`,padding:"0 5px",fontSize:9,
                          borderRadius:2,flexShrink:0,width:42,textAlign:"center"}}>{ev.eventId}</span>
                        <span style={{color:ev.isSuspicious?C.red:C.text,
                          fontFamily:"monospace",fontSize:11,flex:1}}>{sentence(ev)}</span>
                        <span style={{background:`${sC(ev.severity)}18`,color:sC(ev.severity),
                          border:`1px solid ${sC(ev.severity)}33`,padding:"0 4px",
                          fontSize:9,borderRadius:2,flexShrink:0}}>{ev.severity?.toUpperCase()}</span>
                      </div>
                    );
                  })}
                </div>
              ));
            })()}
          </div>
        </GlowCard>
      )}

      {/* ════ BY USER VIEW ════ */}
      {view==="byuser" && (
        <div style={{display:"flex",flexDirection:"column",gap:10}}>
          {S.byUser.map(({name,total,evts,sus})=>{
            const failCnt = evts.filter(e=>[4625,4771,4776].includes(e.eventId)).length;
            const procCnt = evts.filter(e=>e.eventId===4688).length;
            const lgCnt   = evts.filter(e=>e.eventId===4624).length;
            const isOpen  = expandedId==="u:"+name;
            return (
              <GlowCard key={name} style={{borderLeft:`3px solid ${sus?C.red:C.accent}`,padding:"12px 14px"}}>
                <div onClick={()=>setExpandedId(isOpen?null:"u:"+name)}
                  style={{cursor:"pointer"}}>
                  <div style={{display:"flex",alignItems:"center",gap:12,marginBottom:8}}>
                    <span style={{fontSize:24}}>{sus?"⚠️":"👤"}</span>
                    <div style={{flex:1}}>
                      <div style={{display:"flex",alignItems:"center",gap:10}}>
                        <span style={{color:sus?C.red:C.accent,fontFamily:"monospace",fontSize:14,fontWeight:700}}>{name}</span>
                        {sus && <span style={{background:`${C.red}22`,border:`1px solid ${C.red}55`,
                          color:C.red,padding:"1px 6px",fontSize:9,borderRadius:3}}>SUSPICIOUS</span>}
                      </div>
                      <div style={{color:C.textDim,fontFamily:"monospace",fontSize:10,marginTop:2}}>
                        {total.toLocaleString()} total events
                      </div>
                    </div>
                    <span style={{color:C.textDim,fontSize:16}}>{isOpen?"▲":"▼"}</span>
                  </div>
                  {/* Activity chips */}
                  <div style={{display:"flex",gap:6,flexWrap:"wrap"}}>
                    {[
                      lgCnt>0   && `🔓 ${lgCnt} logon${lgCnt!==1?"s":""}`,
                      failCnt>0 && `🚫 ${failCnt} fail${failCnt!==1?"s":""}`,
                      procCnt>0 && `▶️ ${procCnt} process${procCnt!==1?"es":""}`,
                      evts.filter(e=>e.eventId===4698).length>0 && `📅 ${evts.filter(e=>e.eventId===4698).length} task(s)`,
                      evts.filter(e=>e.eventId===7045).length>0 && `🔧 ${evts.filter(e=>e.eventId===7045).length} service(s)`,
                      evts.filter(e=>e.eventId===4740).length>0 && `🔐 ${evts.filter(e=>e.eventId===4740).length} lockout(s)`,
                      evts.filter(e=>e.eventId===4657).length>0 && `🗝 ${evts.filter(e=>e.eventId===4657).length} reg change(s)`,
                      evts.filter(e=>e.eventId===1102).length>0 && `🚨 LOG CLEARED`,
                    ].filter(Boolean).map((t,i)=>(
                      <span key={i} style={{color:C.text,fontFamily:"monospace",fontSize:11,
                        padding:"3px 8px",background:`${C.panelBorder}66`,borderRadius:4}}>{t}</span>
                    ))}
                  </div>
                </div>
                {/* Expanded recent events */}
                {isOpen && (
                  <div style={{marginTop:12,borderTop:`1px solid ${C.panelBorder}`,paddingTop:10}}>
                    <div style={{color:C.textDim,fontFamily:"monospace",fontSize:10,letterSpacing:1,marginBottom:6}}>ALL RECENT ACTIVITY</div>
                    <div style={{overflowY:"auto",maxHeight:280}}>
                      {evts.slice(0,100).map((ev,i)=>{
                        const [,cat]=getCat(ev.eventId);
                        return (
                          <div key={i} style={{display:"flex",gap:8,padding:"3px 0",
                            borderBottom:`1px solid ${C.panelBorder}22`,fontFamily:"monospace",fontSize:10}}>
                            <span style={{color:C.textDim,flexShrink:0,width:130}}>{fmt(ev.timestamp)}</span>
                            <span style={{background:`${cat.color}22`,color:cat.color,padding:"0 4px",
                              borderRadius:2,fontSize:9,flexShrink:0,width:38,textAlign:"center"}}>{ev.eventId}</span>
                            <span style={{color:ev.isSuspicious?C.red:C.textDim,flex:1}}>{sentence(ev)}</span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </GlowCard>
            );
          })}
        </div>
      )}

      {/* ════ BY PROCESS VIEW ════ */}
      {view==="byprocess" && (
        <div style={{display:"flex",flexDirection:"column",gap:8}}>
          {S.byProcess.length===0 && (
            <GlowCard style={{textAlign:"center",padding:40}}>
              <div style={{color:C.textDim,fontFamily:"monospace"}}>No process events (EventID 4688). Enable "Audit Process Creation" policy to capture them.</div>
            </GlowCard>
          )}
          {S.byProcess.map(({name,count,users,sus})=>{
            const SUSP = ["powershell","cmd","wscript","cscript","mshta","regsvr32","rundll32","certutil","bitsadmin","whoami","mimikatz","psexec","wmic","schtasks","at.exe","netstat","ipconfig"];
            const isSusp = sus || SUSP.some(s=>name.toLowerCase().includes(s));
            const PDESC = {
              "powershell.exe":"Windows PowerShell — scripting engine, frequently abused in attacks",
              "cmd.exe":"Command Prompt — Windows command line interpreter",
              "explorer.exe":"Windows Explorer — file manager and desktop shell",
              "svchost.exe":"Service Host — runs Windows background services",
              "lsass.exe":"Local Security Authority — handles auth (prime attack target)",
              "taskmgr.exe":"Task Manager — process monitor",
              "msiexec.exe":"Windows Installer — installs/removes software",
              "wscript.exe":"Windows Script Host — runs VBScript/JScript, frequently abused",
              "cscript.exe":"Console Script Host — command-line scripts, frequently abused",
              "regsvr32.exe":"Register Server — registers DLLs, frequently abused",
              "rundll32.exe":"Run DLL — executes DLL functions, frequently abused",
              "certutil.exe":"Certificate Utility — can download files, frequently abused",
              "mshta.exe":"HTML Application Host — runs HTA files, suspicious",
              "net.exe":"Net commands — user/share/service management",
              "whoami.exe":"Identity query — common attacker recon tool",
              "schtasks.exe":"Scheduled Tasks — task creation/management",
              "wmic.exe":"WMI Client — powerful system queries, frequently abused",
            };
            const desc = PDESC[name.toLowerCase()]||`Executable: ${name}`;
            const userList = [...users].slice(0,4).join(", ");
            const isOpen = expandedId==="p:"+name;
            return (
              <div key={name} style={{background:isSusp?`${C.red}09`:C.panel,
                border:`1px solid ${isSusp?C.red+"55":C.panelBorder}`,
                borderLeft:`3px solid ${isSusp?C.red:C.green}`,borderRadius:6,padding:14}}>
                <div onClick={()=>setExpandedId(isOpen?null:"p:"+name)}
                  style={{display:"flex",alignItems:"center",gap:12,cursor:"pointer"}}>
                  <span style={{fontSize:24}}>{isSusp?"⚠️":"▶️"}</span>
                  <div style={{flex:1}}>
                    <div style={{display:"flex",alignItems:"center",gap:8}}>
                      <span style={{color:isSusp?C.red:C.green,fontFamily:"monospace",fontSize:13,fontWeight:700}}>{name}</span>
                      {isSusp && <span style={{background:`${C.red}22`,border:`1px solid ${C.red}55`,
                        color:C.red,padding:"1px 6px",fontSize:9,borderRadius:3}}>SUSPICIOUS</span>}
                    </div>
                    <div style={{color:C.textDim,fontFamily:"monospace",fontSize:11,marginTop:2}}>{desc}</div>
                    {userList && <div style={{color:C.textDim,fontFamily:"monospace",fontSize:10,marginTop:4}}>Run by: <span style={{color:C.accent}}>{userList}</span></div>}
                  </div>
                  <div style={{textAlign:"right",flexShrink:0}}>
                    <div style={{color:isSusp?C.red:C.green,fontFamily:"monospace",fontSize:24,fontWeight:700}}>{count}</div>
                    <div style={{color:C.textDim,fontFamily:"monospace",fontSize:10}}>runs</div>
                  </div>
                  <span style={{color:C.textDim,fontSize:16}}>{isOpen?"▲":"▼"}</span>
                </div>
                {isOpen && (
                  <div style={{marginTop:10,borderTop:`1px solid ${C.panelBorder}`,paddingTop:8}}>
                    {winEvents.filter(e=>e.eventId===4688&&e.processName===name).slice(0,10).map((ev,i)=>(
                      <div key={i} style={{display:"flex",gap:8,padding:"3px 0",fontFamily:"monospace",fontSize:10,borderBottom:`1px solid ${C.panelBorder}22`}}>
                        <span style={{color:C.textDim,width:130,flexShrink:0}}>{fmt(ev.timestamp)}</span>
                        <span style={{color:C.accent}}>{ev.username||"SYSTEM"}</span>
                        <span style={{color:C.textDim}}>{ev.computer||""}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

    </div>
  );
}


// ─── Severity Donut ────────────────────────────────────────────────────────
function SeverityChart({ events, alerts }) {
  const data = useMemo(() => {
    const m = {};
    events.forEach(e => { const s=e.severity||"info"; m[s]=(m[s]||0)+1; });
    return Object.entries(m).map(([name,value])=>({name:name.toUpperCase(),value})).sort((a,b)=>b.value-a.value);
  }, [events]);
  const SEV_C = {"CRITICAL":C.red,"ERROR":C.red,"WARNING":C.orange,"INFO":C.accent,"HIGH":C.orange,"LOW":C.textDim};
  const COLORS = data.map(d=>SEV_C[d.name]||C.textDim);
  return (
    <GlowCard>
      <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:12}}>
        <AlertTriangle size={16} color={C.orange} />
        <span style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1}}>SEVERITY DIST.</span>
      </div>
      {data.length>0 ? (
        <div style={{display:"flex",alignItems:"center",gap:12}}>
          <ResponsiveContainer width="45%" height={150}>
            <PieChart>
              <Pie data={data} cx="50%" cy="50%" innerRadius={38} outerRadius={65} dataKey="value" strokeWidth={0}>
                {data.map((_,i)=><Cell key={i} fill={COLORS[i]} />)}
              </Pie>
              <Tooltip contentStyle={{background:C.panel,border:`1px solid ${C.panelBorder}`,color:C.text,fontFamily:"monospace",fontSize:11}} />
            </PieChart>
          </ResponsiveContainer>
          <div style={{flex:1}}>
            {data.map((d,i)=>{
              const total=data.reduce((s,x)=>s+x.value,0);
              return (
                <div key={d.name} style={{display:"flex",alignItems:"center",gap:6,marginBottom:6}}>
                  <span style={{width:8,height:8,borderRadius:"50%",background:COLORS[i],flexShrink:0}}/>
                  <span style={{flex:1,color:C.text,fontFamily:"monospace",fontSize:10}}>{d.name}</span>
                  <span style={{color:COLORS[i],fontFamily:"monospace",fontSize:11,fontWeight:700}}>{d.value.toLocaleString()}</span>
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        <div style={{color:C.textDim,textAlign:"center",padding:30,fontFamily:"monospace"}}>NO DATA</div>
      )}
    </GlowCard>
  );
}

// ─── Top Ports Card ────────────────────────────────────────────────────────
function TopPortsCard({ events }) {
  const rows = useMemo(() => {
    const m = {};
    events.forEach(e => {
      if (e.destPort) m[e.destPort]=(m[e.destPort]||0)+1;
    });
    const NAMES = {22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",
      3306:"MySQL",3389:"RDP",5432:"PostgreSQL",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB",
      21:"FTP",20:"FTP-Data",161:"SNMP",389:"LDAP",636:"LDAPS",1433:"MSSQL",5985:"WinRM",5986:"WinRM-S"};
    return Object.entries(m).map(([port,count])=>({port:+port,count,name:NAMES[+port]||""}))
      .sort((a,b)=>b.count-a.count).slice(0,10);
  }, [events]);
  const max = rows[0]?.count||1;
  const PAL = [C.accent,C.green,C.purple,C.yellow,C.orange,C.red,"#44ffcc","#ff44aa","#80cbc4","#f06292"];
  return (
    <GlowCard>
      <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:12}}>
        <Network size={16} color={C.green}/>
        <span style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1}}>TOP PORTS</span>
      </div>
      {rows.length===0 && <div style={{color:C.textDim,textAlign:"center",padding:20,fontFamily:"monospace"}}>No port data</div>}
      {rows.map((r,i)=>(
        <div key={r.port} style={{display:"flex",alignItems:"center",gap:8,marginBottom:7}}>
          <span style={{color:PAL[i%PAL.length],fontFamily:"monospace",fontSize:11,width:44,flexShrink:0}}>{r.port}</span>
          <span style={{color:C.textDim,fontFamily:"monospace",fontSize:10,width:60,flexShrink:0}}>{r.name}</span>
          <div style={{flex:1,height:4,background:`${C.panelBorder}66`,borderRadius:2}}>
            <div style={{height:"100%",width:`${(r.count/max*100).toFixed(0)}%`,background:PAL[i%PAL.length],borderRadius:2,transition:"width 1s"}}/>
          </div>
          <span style={{color:C.text,fontFamily:"monospace",fontSize:11,width:44,textAlign:"right"}}>{r.count.toLocaleString()}</span>
        </div>
      ))}
    </GlowCard>
  );
}

// ─── Recent Alerts Card ────────────────────────────────────────────────────
function RecentAlertsCard({ alerts }) {
  const recent = useMemo(()=>alerts.slice(0,12),[alerts]);
  const sC = s=>({critical:C.red,high:C.orange,warning:C.orange,medium:C.yellow,low:C.accent,info:C.textDim}[s]||C.textDim);
  const icon = s=>s==="critical"?"🔴":s==="high"||s==="warning"?"🟠":s==="medium"?"🟡":"🔵";
  return (
    <GlowCard>
      <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:12}}>
        <AlertTriangle size={16} color={C.red}/>
        <span style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1}}>RECENT ALERTS</span>
        <span style={{marginLeft:"auto",color:C.textDim,fontFamily:"monospace",fontSize:10}}>{alerts.length} total</span>
      </div>
      <div style={{overflowY:"auto",maxHeight:280}}>
        {recent.length===0 && <div style={{color:C.textDim,textAlign:"center",padding:20,fontFamily:"monospace"}}>✓ No alerts</div>}
        {recent.map((a,i)=>(
          <div key={i} style={{display:"flex",gap:8,padding:"7px 0",borderBottom:`1px solid ${C.panelBorder}33`,alignItems:"flex-start"}}>
            <span style={{fontSize:13,flexShrink:0}}>{icon(a.severity)}</span>
            <div style={{flex:1,minWidth:0}}>
              <div style={{color:C.text,fontFamily:"monospace",fontSize:11,fontWeight:700,marginBottom:2}}>{a.name}</div>
              <div style={{color:C.textDim,fontFamily:"monospace",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{a.description}</div>
              {a.sourceIp && <div style={{color:C.accent,fontFamily:"monospace",fontSize:10,marginTop:2}}>SRC: {a.sourceIp}</div>}
            </div>
            <span style={{background:`${sC(a.severity)}22`,border:`1px solid ${sC(a.severity)}44`,color:sC(a.severity),padding:"1px 5px",fontSize:9,borderRadius:2,flexShrink:0}}>{a.severity?.toUpperCase()}</span>
          </div>
        ))}
      </div>
    </GlowCard>
  );
}

// ─── Hourly Heatmap ────────────────────────────────────────────────────────
function HourlyHeatmap({ events }) {
  const data = useMemo(() => {
    // 7 days × 24 hours grid — count events per hour slot
    const now = Date.now();
    const DAY = 86400000;
    const grid = Array.from({length:7},()=>Array(24).fill(0));
    const labels = [];
    for (let d=6;d>=0;d--) {
      const dt = new Date(now - d*DAY);
      labels.push(dt.toLocaleDateString([],{weekday:"short"}));
    }
    for (const e of events) {
      if (!e.timestamp) continue;
      const ts = new Date(e.timestamp).getTime();
      if (isNaN(ts)) continue;
      const dayIdx = Math.floor((now-ts)/DAY);
      if (dayIdx>=0 && dayIdx<7) {
        const hour = (ts/3600000|0) % 24; // fast hour extraction
        grid[6-dayIdx][hour]++;
      }
    }
    const max = Math.max(1, ...grid.flat());
    return { grid, labels, max };
  }, [events]);

  const cellColor = (v) => {
    if (!v) return `${C.panelBorder}44`;
    const intensity = Math.min(v / data.max, 1);
    if (intensity > 0.7) return C.red;
    if (intensity > 0.4) return C.orange;
    if (intensity > 0.15) return C.yellow;
    return `${C.accent}99`;
  };

  return (
    <GlowCard>
      <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:12}}>
        <Clock size={16} color={C.purple}/>
        <span style={{color:C.text,fontFamily:"monospace",fontSize:13,letterSpacing:1}}>ACTIVITY HEATMAP — LAST 7 DAYS</span>
      </div>
      <div style={{overflowX:"auto"}}>
        {/* Hour labels */}
        <div style={{display:"flex",gap:2,marginBottom:4,paddingLeft:36}}>
          {[0,3,6,9,12,15,18,21].map(h=>(
            <span key={h} style={{color:C.textDim,fontFamily:"monospace",fontSize:9,width:h===0?28:Math.floor(24/8)*14,textAlign:"center"}}>{h}h</span>
          ))}
        </div>
        {data.grid.map((row,di)=>(
          <div key={di} style={{display:"flex",alignItems:"center",gap:2,marginBottom:2}}>
            <span style={{color:C.textDim,fontFamily:"monospace",fontSize:9,width:32,flexShrink:0}}>{data.labels[di]}</span>
            {row.map((v,hi)=>(
              <div key={hi} title={`${data.labels[di]} ${hi}:00 — ${v} events`} style={{
                width:14,height:14,borderRadius:2,flexShrink:0,
                background:cellColor(v),cursor:"default",transition:"background .3s"
              }}/>
            ))}
          </div>
        ))}
        {/* Legend */}
        <div style={{display:"flex",alignItems:"center",gap:6,marginTop:8}}>
          <span style={{color:C.textDim,fontFamily:"monospace",fontSize:9}}>Low</span>
          {[C.accent,C.yellow,C.orange,C.red].map((c,i)=>(
            <div key={i} style={{width:12,height:12,borderRadius:2,background:c}}/>
          ))}
          <span style={{color:C.textDim,fontFamily:"monospace",fontSize:9}}>High</span>
        </div>
      </div>
    </GlowCard>
  );
}


// ─── Full-screen loading overlay with progress bar ──────────────────────────
function LoadingOverlay({ progress, step, statusMsg }) {
  if (progress === 0 && !step) return null;

  // Animated log lines to show while loading
  const FAKE_LINES = [
    "Initializing parser engine...",
    "Reading file header...",
    "Detecting log format...",
    "Extracting packet frames...",
    "Decoding binary structures...",
    "Running threat detection rules...",
    "Analysing IP conversations...",
    "Building event timeline...",
    "Computing protocol statistics...",
    "Scanning for anomalies...",
    "Cross-referencing event IDs...",
    "Generating security alerts...",
    "Finalizing dashboard data...",
  ];

  // Show lines proportional to progress
  const visibleLines = FAKE_LINES.slice(0, Math.max(1, Math.ceil(progress / 100 * FAKE_LINES.length)));

  return (
    <div style={{
      position:"fixed", inset:0, zIndex:9999,
      background:"rgba(3,7,18,0.97)",
      display:"flex", flexDirection:"column",
      alignItems:"center", justifyContent:"center",
      fontFamily:"'Courier New',monospace",
    }}>
      {/* Animated radar / logo */}
      <div style={{ position:"relative", width:120, height:120, marginBottom:32 }}>
        {/* Outer ring */}
        <div style={{
          position:"absolute", inset:0, borderRadius:"50%",
          border:`2px solid ${C.accent}33`,
          animation:"spin 3s linear infinite",
        }}/>
        {/* Middle ring */}
        <div style={{
          position:"absolute", inset:12, borderRadius:"50%",
          border:`2px solid ${C.accent}66`,
          animation:"spin 2s linear infinite reverse",
        }}/>
        {/* Inner ring */}
        <div style={{
          position:"absolute", inset:24, borderRadius:"50%",
          border:`2px solid ${C.accent}`,
          boxShadow:`0 0 20px ${C.accent}66`,
          animation:"spin 1.5s linear infinite",
        }}/>
        {/* Center dot */}
        <div style={{
          position:"absolute", inset:"50%", width:16, height:16,
          marginTop:-8, marginLeft:-8,
          borderRadius:"50%", background:C.accent,
          boxShadow:`0 0 20px ${C.accent}`,
        }}/>
        {/* Sweep line */}
        <div style={{
          position:"absolute", inset:0, borderRadius:"50%", overflow:"hidden",
        }}>
          <div style={{
            position:"absolute", top:"50%", left:"50%",
            width:"50%", height:2,
            background:`linear-gradient(90deg,${C.accent},transparent)`,
            transformOrigin:"left center",
            animation:"spin 1.5s linear infinite",
          }}/>
        </div>
        {/* Percentage text */}
        <div style={{
          position:"absolute", inset:0,
          display:"flex", alignItems:"center", justifyContent:"center",
          color:C.accent, fontSize:18, fontWeight:700, letterSpacing:2,
        }}>{progress}%</div>
      </div>

      {/* Title */}
      <div style={{ color:C.accent, fontSize:20, letterSpacing:6, marginBottom:8, textShadow:`0 0 20px ${C.accent}` }}>
        SOC ANALYZER
      </div>
      <div style={{ color:C.textDim, fontSize:11, letterSpacing:4, marginBottom:32 }}>
        PROCESSING FILE
      </div>

      {/* Progress bar */}
      <div style={{ width:440, maxWidth:"80vw", marginBottom:12 }}>
        <div style={{ display:"flex", justifyContent:"space-between", marginBottom:6 }}>
          <span style={{ color:C.textDim, fontSize:10, letterSpacing:2 }}>PROGRESS</span>
          <span style={{ color:C.accent, fontSize:10, letterSpacing:2 }}>{progress}%</span>
        </div>
        <div style={{ height:6, background:`${C.panelBorder}55`, borderRadius:3, overflow:"hidden" }}>
          <div style={{
            height:"100%", width:`${progress}%`,
            background:`linear-gradient(90deg,${C.accent},${C.green})`,
            borderRadius:3,
            boxShadow:`0 0 10px ${C.accent}88`,
            transition:"width 0.3s ease",
          }}/>
        </div>
      </div>

      {/* Current step */}
      <div style={{
        color:C.text, fontSize:12, letterSpacing:1, marginBottom:24,
        height:18, width:440, maxWidth:"80vw",
        overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap",
        textAlign:"center",
      }}>
        {step || statusMsg || "Processing..."}
      </div>

      {/* Scrolling log lines */}
      <div style={{
        width:480, maxWidth:"85vw", height:140,
        background:`${C.panel}99`, border:`1px solid ${C.panelBorder}`,
        borderRadius:4, padding:"10px 14px", overflow:"hidden",
        position:"relative",
      }}>
        <div style={{ color:C.textDim, fontSize:9, letterSpacing:2, marginBottom:8 }}>ANALYSIS LOG</div>
        {visibleLines.map((line, i) => (
          <div key={i} style={{
            color: i === visibleLines.length - 1 ? C.accent : C.textDim,
            fontSize:10, lineHeight:1.7, letterSpacing:.5,
            opacity: i === visibleLines.length - 1 ? 1 : 0.5 + (i / visibleLines.length) * 0.5,
          }}>
            <span style={{ color:C.green, marginRight:6 }}>›</span>{line}
          </div>
        ))}
        {/* Blinking cursor */}
        <span style={{ color:C.accent, animation:"blink 1s infinite" }}>█</span>
        {/* Fade top */}
        <div style={{
          position:"absolute", top:0, left:0, right:0, height:30,
          background:`linear-gradient(${C.panel}99,transparent)`,
          pointerEvents:"none",
        }}/>
      </div>

      <style>{`
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
        @keyframes blink { 0%,100% { opacity:1; } 50% { opacity:0; } }
      `}</style>
    </div>
  );
}


function UploadArea({ onFiles, isLoading }) {
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef(null);
  const handleDrop = (e) => { e.preventDefault(); setDragging(false); const files=[...e.dataTransfer.files]; if(files.length>0) onFiles(files); };
  return (
    <div onDragOver={(e)=>{e.preventDefault();setDragging(true);}} onDragLeave={()=>setDragging(false)} onDrop={handleDrop} onClick={()=>inputRef.current?.click()} style={{ border:`2px dashed ${dragging?C.accent:C.panelBorder}`, borderRadius:8, padding:"20px 32px", textAlign:"center", cursor:"pointer", background:dragging?`${C.accent}11`:"transparent", transition:"all 0.2s" }}>
      <input ref={inputRef} type="file" multiple accept="*" style={{ display:"none" }} onChange={e=>onFiles([...e.target.files])} />
      <Upload size={24} color={C.accent} style={{ margin:"0 auto 8px" }} />
      <div style={{ color:C.text, fontFamily:"monospace", fontSize:13 }}>{isLoading?"Processing...":"Drop log files here or click to browse"}</div>
      <div style={{ color:C.textDim, fontFamily:"monospace", fontSize:11, marginTop:4 }}>Drop any file — .evtx · pcapng · pcap · auth.log · syslog · kern.log · dmesg · audit.log · cron · sudo · nginx · json · csv · suricata · zeek · snort · IIS · AWS · any log</div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// MAIN DASHBOARD
// ─────────────────────────────────────────────────────────────



// ── Memoize all heavy chart components to prevent unnecessary re-renders ──
TrafficChart = React.memo(TrafficChart);
ProtocolChart = React.memo(ProtocolChart);
EventTypeChart = React.memo(EventTypeChart);
NetworkGraph = React.memo(NetworkGraph);
TopIPsTable = React.memo(TopIPsTable);
SeverityChart = React.memo(SeverityChart);
TopPortsCard = React.memo(TopPortsCard);
HourlyHeatmap = React.memo(HourlyHeatmap);
RecentAlertsCard = React.memo(RecentAlertsCard);
LogsList = React.memo(LogsList);
AlertsPanel = React.memo(AlertsPanel);

export default function Dashboard() {
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [isLoading,    setIsLoading]    = useState(false);
  const [loadProgress, setLoadProgress] = useState(0);     // 0-100
  const [loadStep,     setLoadStep]     = useState("");     // current step label
  const [loadedFiles,  setLoadedFiles]  = useState([]);
  const [activeTab,    setActiveTab]    = useState("overview");
  const [statusMsg,    setStatusMsg]    = useState("");
  const [isTabPending, startTabTransition] = useTransition();
  const [mountedTabs, setMountedTabs] = useState(() => new Set(["overview"]));

  const chartEvents = useDeferredValue(events);
  const chartAlerts = useDeferredValue(alerts);
  const recentEvents = useMemo(() => (
    events.length > 200 ? events.slice(events.length - 200) : events
  ), [events]);

  const processEvents = useCallback((newEvents) => {
    const allAlerts = runThreatDetection(newEvents);
    setAlerts(allAlerts);
    return allAlerts;
  }, []);

  // ── FILE HANDLER with real progress tracking ────────────────────────────
  const handleFiles = useCallback(async (files) => {
    setIsLoading(true);
    setLoadProgress(0);
    setLoadStep("Reading files...");
    const allEvents = [...events];
    const names     = [];
    const total      = files.length;

    for (let fi = 0; fi < files.length; fi++) {
      const file = files[fi];
      const nm   = file.name.toLowerCase();
      names.push(file.name);

      // Progress: each file is one slice of 0→85%
      // The remaining 15% is used for threat detection
      const fileStart = Math.round((fi / total) * 85);
      const fileEnd   = Math.round(((fi + 1) / total) * 85);

      try {
        if (nm.endsWith(".evtx")) {
          setLoadStep(`Reading ${file.name}…`);
          setLoadProgress(fileStart + 5);
          const buf = await file.arrayBuffer();

          setLoadStep(`Parsing Windows Event Log: ${file.name}…`);
          setLoadProgress(fileStart + 20);
          // Yield to browser to paint progress
          await new Promise(r => setTimeout(r, 0));

          try {
            const parsed = parseEvtx(buf);
            allEvents.push(...parsed);
            setLoadProgress(fileEnd);
            setStatusMsg(`✓ ${parsed.length.toLocaleString()} Windows events from ${file.name}`);
          } catch (e) {
            setStatusMsg(`✗ Cannot parse EVTX ${file.name}: ${e.message}`);
          }

        } else if (nm.endsWith(".pcapng") || nm.endsWith(".pcap") || nm.endsWith(".cap")) {
          setLoadStep(`Reading capture file: ${file.name}…`);
          setLoadProgress(fileStart + 5);
          const buf = await file.arrayBuffer();

          setLoadStep(`Parsing packets: ${file.name}…`);
          setLoadProgress(fileStart + 20);
          await new Promise(r => setTimeout(r, 0));

          let parsed = [];
          try {
            parsed = parsePcapngBuffer(buf);
          } catch (e1) {
            try { parsed = parsePcapBuffer(buf); } catch (e2) {
              setStatusMsg(`✗ Cannot parse ${file.name}: ${e2.message}`);
              setLoadProgress(fileEnd);
              continue;
            }
          }
          allEvents.push(...parsed);
          setLoadProgress(fileEnd);
          setStatusMsg(`✓ ${parsed.length.toLocaleString()} packets from ${file.name}`);

        } else {
          // Large text files — chunk-parse with progress updates
          setLoadStep(`Reading ${file.name}…`);
          setLoadProgress(fileStart + 3);
          const text  = await file.text();
          const lines = text.split(/\r?\n/);
          const CHUNK = 5000;
          const chunks = Math.ceil(lines.length / CHUNK);

          setLoadStep(`Parsing ${file.name} (${lines.length.toLocaleString()} lines)…`);
          await new Promise(r => setTimeout(r, 0));

          // Parse in chunks so progress bar actually moves
          let parsed = [];
          for (let ci = 0; ci < chunks; ci++) {
            const slice = lines.slice(ci * CHUNK, (ci + 1) * CHUNK).join("\n");
            // Re-use parseAnyTextFile on the chunk — pass filename for format detection
            const chunkEvts = parseAnyTextFile(slice, file.name);
            parsed.push(...chunkEvts);

            // Update progress proportionally within this file's slice
            const chunkPct = Math.round(((ci + 1) / chunks) * (fileEnd - fileStart - 5));
            setLoadProgress(fileStart + 5 + chunkPct);
            setLoadStep(`Parsing ${file.name} — ${Math.round(((ci+1)/chunks)*100)}% (${parsed.length.toLocaleString()} events found)…`);

            // Yield every chunk so the browser can repaint
            if (ci % 3 === 2) await new Promise(r => setTimeout(r, 0));
          }

          allEvents.push(...parsed);
          setLoadProgress(fileEnd);
          setStatusMsg(`✓ ${parsed.length.toLocaleString()} events from ${file.name}`);
        }

      } catch (e) {
        setStatusMsg(`✗ Error: ${file.name}: ${e.message}`);
        setLoadProgress(fileEnd);
      }
    }

    // Threat detection phase (85→95%)
    setLoadStep(`Running threat detection on ${allEvents.length.toLocaleString()} events…`);
    setLoadProgress(88);
    await new Promise(r => setTimeout(r, 0));

    setEvents(allEvents);
    processEvents(allEvents);

    setLoadProgress(97);
    setLoadStep("Building dashboard…");
    await new Promise(r => setTimeout(r, 0));

    setLoadedFiles(prev => [...prev, ...names]);
    setLoadProgress(100);
    setLoadStep("");
    setIsLoading(false);
  }, [events, processEvents]);

  const clearData = () => { setEvents([]); setAlerts([]); setLoadedFiles([]); setStatusMsg("Cleared all data"); };

  const stats = useMemo(() => {
    // SINGLE PASS — compute everything at once, no repeated filters
    const actors = new Set();
    let packets=0, webReqs=0, winEvents=0, critical=0, warnings=0, authFails=0, suspicious=0, fwBlocks=0, connections=0;
    const connSet = new Set();
    const typeSet = new Set();
    const NET_PROTOS = new Set(["TCP","UDP","ICMP","DNS","HTTP","HTTPS","SSH","FTP","ZEEK"]);
    const AUTH_FAIL_TYPES = new Set(["ssh_failed_login","windows_logon_fail"]);
    const AUTH_FAIL_IDS = new Set([4625,4771,4776]);
    for (const e of events) {
      // actors
      if (e.sourceIp && e.sourceIp !== "0.0.0.0") actors.add(e.sourceIp);
      if (e.computer) actors.add("h:"+e.computer);
      if (e.username && e.username !== "SYSTEM" && e.username !== "-") actors.add("u:"+e.username);
      // counts
      if (e.eventType) typeSet.add(e.eventType);
      if (e.eventType==="network_packet"||NET_PROTOS.has(e.protocol)) packets++;
      if (e.eventType?.startsWith("web")||e.protocol==="HTTP"||e.protocol==="HTTPS") webReqs++;
      if (e.protocol==="WINDOWS"||e.protocol==="WINSEC"||e.eventId) winEvents++;
      if (e.severity==="critical") critical++;
      if (e.severity==="warning") warnings++;
      if (AUTH_FAIL_TYPES.has(e.eventType)||AUTH_FAIL_IDS.has(e.eventId)) authFails++;
      if (e.isSuspicious) suspicious++;
      if (e.eventType==="firewall"||e.eventId===5157||e.eventId===5152) fwBlocks++;
      if (e.sourceIp&&e.destIp) connSet.add(e.sourceIp+"|"+e.destIp);
    }
    const criticalAlerts = alerts.filter(a=>a.severity==="critical"||a.severity==="high").length;
    return {
      total:events.length, uniqueActors:actors.size,
      packets, webReqs, winEvents, critical, warnings, authFails, suspicious, fwBlocks,
      connections:connSet.size, criticalAlerts, eventTypes:typeSet.size
    };
  }, [events, alerts]);

  const tabs = ["overview","logs","threats","network","windows"];

  const setTab = useCallback((tab) => {
    startTabTransition(() => {
      setActiveTab(tab);
      setMountedTabs(prev => {
        if (prev.has(tab)) return prev;
        const next = new Set(prev);
        next.add(tab);
        return next;
      });
    });
  }, [startTabTransition]);

  return (
    <div style={{ background:C.bg, minHeight:"100vh", color:C.text, fontFamily:"system-ui, sans-serif" }}>
      {/* Loading overlay — shown whenever isLoading is true */}
      {isLoading && <LoadingOverlay progress={loadProgress} step={loadStep} statusMsg={statusMsg} />}
      <style>{`
        @keyframes ping { 75%,100% { transform: scale(2); opacity: 0; } }
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: ${C.panel}; }
        ::-webkit-scrollbar-thumb { background: ${C.panelBorder}; border-radius: 3px; }
        * { box-sizing: border-box; }
      `}</style>

      {/* HEADER */}
      <div style={{ background:`linear-gradient(180deg, ${C.panel} 0%, ${C.bg} 100%)`, borderBottom:`1px solid ${C.panelBorder}`, padding:"12px 24px", display:"flex", alignItems:"center", justifyContent:"space-between", position:"sticky", top:0, zIndex:100 }}>
        <div style={{ display:"flex", alignItems:"center", gap:16 }}>
          <div style={{ display:"flex", alignItems:"center", gap:10 }}>
            <Shield size={24} color={C.accent} />
            <div>
              <div style={{ color:C.accent, fontFamily:"'Courier New', monospace", fontSize:16, fontWeight:700, letterSpacing:3 }}>SOC ANALYZER</div>
              <div style={{ color:C.textDim, fontSize:10, fontFamily:"monospace", letterSpacing:2 }}>SECURITY OPERATIONS CENTER · REACT EDITION</div>
            </div>
          </div>
          <div style={{ width:1, height:36, background:C.panelBorder }} />
          <div style={{ display:"flex", gap:8 }}>
            {tabs.map(tab=>(
              <button key={tab} onClick={()=>setTab(tab)} style={{ background:activeTab===tab?`${C.accent}22`:"transparent", border:`1px solid ${activeTab===tab?C.accent:C.panelBorder}`, color:activeTab===tab?C.accent:C.textDim, borderRadius:4, padding:"5px 14px", cursor:"pointer", fontFamily:"monospace", fontSize:11, textTransform:"uppercase", letterSpacing:1 }}>{tab}</button>
            ))}
          </div>
        </div>
        <div style={{ display:"flex", alignItems:"center", gap:12 }}>
          {statusMsg&&!isLoading&&<span style={{ color:C.textDim, fontFamily:"monospace", fontSize:11 }}>{statusMsg}</span>}
          {isTabPending && !isLoading && <span style={{ color:C.textDim, fontFamily:"monospace", fontSize:11 }}>Switching viewâ€¦</span>}
          <div style={{ display:"flex", alignItems:"center", gap:6 }}>
            <PulsingDot color={events.length>0?C.green:C.textDim} />
            <span style={{ color:C.textDim, fontFamily:"monospace", fontSize:11 }}>{events.length>0?`${events.length} EVENTS`:"STANDBY"}</span>
          </div>
          {stats.criticalAlerts>0&&(
            <div style={{ display:"flex", alignItems:"center", gap:6, background:`${C.red}22`, border:`1px solid ${C.red}44`, borderRadius:4, padding:"4px 10px" }}>
              <AlertTriangle size={13} color={C.red} />
              <span style={{ color:C.red, fontFamily:"monospace", fontSize:11, fontWeight:700 }}>{stats.criticalAlerts} HIGH THREATS</span>
            </div>
          )}
        </div>
      </div>

      <div style={{ padding:20 }}>
        {/* OVERVIEW */}
        {/* ═══════ OVERVIEW ═══════ */}
        {mountedTabs.has("overview")&&(
          <div style={{ display: activeTab==="overview" ? "block" : "none" }}>
          <>
            {/* Upload row */}
            <div style={{display:"grid",gridTemplateColumns:"1fr auto",gap:12,marginBottom:14}}>
              <UploadArea onFiles={handleFiles} isLoading={isLoading} />
              <div style={{display:"flex",flexDirection:"column",gap:8}}>
                <button onClick={clearData} style={{background:"transparent",border:`1px solid ${C.panelBorder}`,color:C.textDim,borderRadius:6,padding:"10px 18px",cursor:"pointer",fontFamily:"monospace",fontSize:12,display:"flex",alignItems:"center",gap:8}}>
                  <X size={14}/> CLEAR ALL
                </button>
                {loadedFiles.length>0&&(
                  <div style={{background:C.panel,border:`1px solid ${C.panelBorder}`,borderRadius:4,padding:"8px 12px"}}>
                    <div style={{color:C.textDim,fontSize:10,fontFamily:"monospace",marginBottom:4}}>LOADED FILES</div>
                    {loadedFiles.map(f=><div key={f} style={{color:C.green,fontSize:10,fontFamily:"monospace"}}>✓ {f}</div>)}
                  </div>
                )}
              </div>
            </div>

            {/* KPI row — 8 cards */}
            <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:8,marginBottom:12}}>
              <MetricCard icon={Database}      label="Total Events"    value={stats.total.toLocaleString()}          color={C.accent}  sublabel="all parsed entries" />
              <MetricCard icon={AlertTriangle} label="Active Alerts"   value={alerts.length}                         color={alerts.length>0?C.red:C.green}    sublabel={`${stats.criticalAlerts} critical/high`} />
              <MetricCard icon={Globe}         label="Unique Actors"   value={stats.uniqueActors}                    color={C.purple}  sublabel="IPs · hosts · users" />
              <MetricCard icon={Shield}        label="Critical Events" value={stats.critical.toLocaleString()} color={C.red} sublabel="need immediate action" />
            </div>
            <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:8,marginBottom:14}}>
              <MetricCard icon={Wifi}          label={stats.winEvents>stats.packets?"Win Events":"Net Packets"}  value={(stats.winEvents>stats.packets?stats.winEvents:stats.packets).toLocaleString()} color={C.green}  sublabel={stats.winEvents>stats.packets?"windows event log":"network events"} />
              <MetricCard icon={Activity}      label="Web Requests"    value={stats.webReqs.toLocaleString()}        color={C.yellow}  sublabel="HTTP/HTTPS events" />
              <MetricCard icon={Lock}          label="Auth Failures"   value={stats.authFails.toLocaleString()} color={C.orange} sublabel="failed logins" />
              <MetricCard icon={TrendingUp}    label="Suspicious"      value={stats.suspicious.toLocaleString()} color={C.orange} sublabel="flagged events" />
            </div>

            {/* Row 1: Timeline full-width */}
            <div style={{marginBottom:12}}>
              <TrafficChart events={chartEvents} />
            </div>

            {/* Row 2: Protocol + Severity donut side by side */}
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr 1fr",gap:12,marginBottom:12}}>
              <ProtocolChart events={chartEvents} />
              <SeverityChart events={chartEvents} alerts={chartAlerts} />
              <TopPortsCard events={chartEvents} />
            </div>

            {/* Row 3: Event Types bar + Top Actors */}
            <div style={{display:"grid",gridTemplateColumns:"3fr 2fr",gap:12,marginBottom:12}}>
              <EventTypeChart events={chartEvents} />
              <TopIPsTable events={chartEvents} />
            </div>

            {/* Row 4: Recent alerts + Geo/IP breakdown */}
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:12,marginBottom:12}}>
              <RecentAlertsCard alerts={chartAlerts} />
              <HourlyHeatmap events={chartEvents} />
            </div>

            {/* Row 5: Network graph full width */}
            <div style={{marginBottom:12}}>
              <NetworkGraph events={chartEvents} />
            </div>

            {/* Row 6: Live log stream */}
            <div style={{height:320}}>
              <LogsList events={recentEvents} />
            </div>
          </>
          </div>
        )}

        {/* ═══════ LOGS ═══════ */}
        {mountedTabs.has("logs")&&(
          <div style={{ display: activeTab==="logs" ? "block" : "none" }}>
          <div style={{display:"flex",flexDirection:"column",gap:10}}>
            {/* KPI row */}
            <div style={{display:"grid",gridTemplateColumns:"repeat(5,1fr)",gap:8}}>
              <MetricCard icon={Database}      label="Total Logs"     value={stats.total.toLocaleString()}       color={C.accent}  sublabel="all entries" />
              <MetricCard icon={Globe}         label="Unique Actors"  value={stats.uniqueActors}                 color={C.purple}  sublabel="IPs · hosts · users" />
              <MetricCard icon={AlertTriangle} label="Warnings"       value={stats.warnings.toLocaleString()} color={C.orange} sublabel="warning events" />
              <MetricCard icon={Shield}        label="Critical"       value={stats.critical.toLocaleString()}    color={C.red}     sublabel="critical events" />
              <MetricCard icon={Activity}      label="Event Types"    value={stats.eventTypes} color={C.green} sublabel="unique categories" />
            </div>
            {/* Full-width log list — main focus of this tab */}
            <LogsList events={events} />
            {/* Charts row below */}
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr 1fr",gap:10}}>
              <TrafficChart events={chartEvents} />
              <EventTypeChart events={chartEvents} />
              <TopIPsTable events={chartEvents} />
            </div>
          </div>
          </div>
        )}

        {/* ═══════ THREATS ═══════ */}
        {mountedTabs.has("threats")&&(
          <div style={{ display: activeTab==="threats" ? "block" : "none" }}>
          <div style={{display:"flex",flexDirection:"column",gap:12}}>
            <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:8}}>
              {["critical","high","medium","low"].map(sev=>(
                <MetricCard key={sev} icon={Shield} label={sev.toUpperCase()} value={alerts.filter(a=>a.severity===sev).length} color={SEVERITY_COLORS[sev]} sublabel={sev+" severity alerts"} />
              ))}
            </div>
            <div style={{display:"grid",gridTemplateColumns:"3fr 2fr",gap:12}}>
              <div style={{height:520}}><AlertsPanel alerts={chartAlerts} /></div>
              <div style={{display:"flex",flexDirection:"column",gap:12}}>
                <SeverityChart events={chartEvents} alerts={chartAlerts} />
                <RecentAlertsCard alerts={chartAlerts} />
              </div>
            </div>
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:12}}>
              <TrafficChart events={chartEvents} />
              <EventTypeChart events={chartEvents} />
            </div>
          </div>
          </div>
        )}

        {/* ═══════ NETWORK ═══════ */}
        {mountedTabs.has("network")&&(
          <div style={{ display: activeTab==="network" ? "block" : "none" }}>
          <div style={{display:"flex",flexDirection:"column",gap:12}}>
            <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:8}}>
              <MetricCard icon={Wifi}    label="Packets"     value={stats.packets.toLocaleString()} color={C.green} />
              <MetricCard icon={Globe}   label="Actors"      value={stats.uniqueActors}             color={C.accent} />
              <MetricCard icon={Network} label="Connections" value={stats.connections} color={C.purple} />
              <MetricCard icon={Shield}  label="FW Blocks"   value={stats.fwBlocks} color={C.red} sublabel="blocked connections" />
            </div>
            <div style={{display:"grid",gridTemplateColumns:"3fr 2fr",gap:12}}>
              <NetworkGraph events={chartEvents} />
              <div style={{display:"flex",flexDirection:"column",gap:12}}>
                <ProtocolChart events={chartEvents} />
                <TopPortsCard events={chartEvents} />
              </div>
            </div>
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:12}}>
              <TopIPsTable events={chartEvents} />
              <TrafficChart events={chartEvents} />
            </div>
          </div>
          </div>
        )}

        {/* ═══════ WINDOWS ═══════ */}
        {mountedTabs.has("windows")&&(
          <div style={{ display: activeTab==="windows" ? "block" : "none" }}>
            <WindowsActivityTab events={chartEvents} alerts={chartAlerts} />
          </div>
        )}
      </div>
    </div>
  );
}
