import { useEffect, useMemo, useState, type FormEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Peer = {
  address: string;
  peer: {
    identity: { username: number[]; hostname: number[] };
    supports_utf8: boolean;
    first_seen_at: number;
    is_absent: boolean;
  };
};
type Snapshot = { running: boolean; is_absent: boolean; peers: Peer[] };
type ProtocolEvent = {
  type: string;
  peer?: Peer["peer"];
  sender?: { username: number[]; hostname: number[] };
  decoded_text?: string | null;
  decode_error?: string | null;
  change?: string;
};
type SessionEvent =
  | { type: "started"; local_address: string }
  | { type: "protocol"; source: string; event: ProtocolEvent }
  | { type: "message_submitted"; target: string; encoding: string }
  | { type: "transport_error"; message: string }
  | { type: "events_dropped"; count: number }
  | { type: "stopped" };

function decodeIdentity(bytes: number[]) {
  return new TextDecoder().decode(new Uint8Array(bytes));
}
function identityLabel(peer: Peer["peer"]) {
  return decodeIdentity(peer.identity.username) + "@" + decodeIdentity(peer.identity.hostname);
}

function App() {
  const [bindAddress, setBindAddress] = useState("0.0.0.0:2425");
  const [announceTargets, setAnnounceTargets] = useState("");
  const [username, setUsername] = useState("");
  const [hostname, setHostname] = useState("");
  const [localAddress, setLocalAddress] = useState<string | null>(null);
  const [peers, setPeers] = useState<Peer[]>([]);
  const [isAbsent, setIsAbsent] = useState(false);
  const [selectedTarget, setSelectedTarget] = useState("");
  const [message, setMessage] = useState("");
  const [activity, setActivity] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const running = localAddress !== null;
  const selectedPeer = useMemo(
    () => peers.find((peer) => peer.address === selectedTarget),
    [peers, selectedTarget],
  );

  async function refreshSnapshot() {
    try {
      const snapshot = await invoke<Snapshot>("get_snapshot");
      setPeers(snapshot.peers);
      setIsAbsent(snapshot.is_absent);
      setSelectedTarget((current) =>
        snapshot.peers.some((peer) => peer.address === current)
          ? current
          : snapshot.peers[0]?.address ?? "",
      );
    } catch (cause) {
      setError(String(cause));
    }
  }

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen<SessionEvent>("session-event", ({ payload }) => {
      if (payload.type === "started") {
        setLocalAddress(payload.local_address);
        setActivity((items) => [ "Session started on " + payload.local_address, ...items].slice(0, 30));
      } else if (payload.type === "protocol") {
        const event = payload.event;
        if (event.type === "peer_joined" && event.peer) {
          setActivity((items) => [ "Peer discovered: " + identityLabel(event.peer!) + " (" + payload.source + ")", ...items].slice(0, 30));
          void refreshSnapshot();
        } else if (event.type === "peer_departed") {
          setActivity((items) => [ "Peer departed: " + payload.source, ...items].slice(0, 30));
          void refreshSnapshot();
        } else if (event.type === "message_received") {
          const sender = event.sender
            ? decodeIdentity(event.sender.username) + "@" + decodeIdentity(event.sender.hostname)
            : "Unknown sender";
          setActivity((items) => [ "Message from " + sender + ": " + (event.decoded_text ?? "[decode failed]"), ...items].slice(0, 30));
        }
      } else if (payload.type === "message_submitted") {
        setActivity((items) => [ "UDP message submitted to " + payload.target + " (" + payload.encoding + ")", ...items].slice(0, 30));
      } else if (payload.type === "transport_error") {
        setActivity((items) => [ "Transport: " + payload.message, ...items].slice(0, 30));
      } else if (payload.type === "events_dropped") {
        setActivity((items) => [ "Warning: " + payload.count + " UI events were dropped; refresh the peer snapshot", ...items].slice(0, 30));
        void refreshSnapshot();
      } else if (payload.type === "stopped") {
        setLocalAddress(null);
        setPeers([]);
        setActivity((items) => ["Session stopped", ...items].slice(0, 30));
      }
    }).then((stopListening) => {
      unlisten = stopListening;
    }).catch((cause) => setError(String(cause)));
    return () => unlisten?.();
  }, []);

  async function startSession(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const targets = announceTargets.split(",").map((value) => value.trim()).filter(Boolean);
      const address = await invoke<string>("start_session", {
        bindAddress,
        announceTo: targets,
        username,
        hostname,
      });
      setLocalAddress(address);
      setActivity((items) => ["Session started on " + address, ...items].slice(0, 30));
      await refreshSnapshot();
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  }

  async function discover() {
    setBusy(true);
    setError(null);
    try {
      await invoke("discover");
      await refreshSnapshot();
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  }

  async function setPresence(absent: boolean) {
    setBusy(true);
    setError(null);
    try {
      await invoke("set_presence", { isAbsent: absent });
      setIsAbsent(absent);
      setActivity((items) => [(absent ? "Absence" : "Presence") + " announced", ...items].slice(0, 30));
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  }

  async function stopSession() {
    setBusy(true);
    setError(null);
    try {
      await invoke("stop_session");
      setLocalAddress(null);
      setIsAbsent(false);
      setPeers([]);
      setActivity((items) => ["Session stopped", ...items].slice(0, 30));
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  }

  async function sendMessage(event: FormEvent) {
    event.preventDefault();
    if (!selectedTarget || !message.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const encoding = await invoke<string>("send_message", { target: selectedTarget, text: message });
      setActivity((items) => ["Message submitted to " + selectedTarget + " (" + encoding + ")", ...items].slice(0, 30));
      setMessage("");
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="ipmsg-window">
      <header className="titlebar"><div className="app-title"><span className="app-icon">IP</span><span>IP Messenger</span></div><span className="window-state">{running ? "接続中" : "未接続"}</span></header>
      {!running ? (
        <form className="connect-dialog" onSubmit={startSession}>
          <h1>IP Messenger</h1><p>ネットワーク設定を入力して開始してください。</p>
          <label>バインドアドレス<input value={bindAddress} onChange={(event) => setBindAddress(event.target.value)} required /></label>
          <label>検索先アドレス<input value={announceTargets} onChange={(event) => setAnnounceTargets(event.target.value)} placeholder="192.168.1.255:2425" required /><small>複数指定する場合はカンマで区切ります。</small></label>
          <div className="two-columns"><label>ユーザー名<input value={username} onChange={(event) => setUsername(event.target.value)} required maxLength={64} /></label><label>コンピュータ名<input value={hostname} onChange={(event) => setHostname(event.target.value)} required maxLength={64} /></label></div>
          <button type="submit" disabled={busy}>開始</button>
        </form>
      ) : (
        <>
          <nav className="toolbar"><button onClick={discover} disabled={busy}>🔍 検索</button><button onClick={() => void setPresence(!isAbsent)} disabled={busy}>{isAbsent ? "在席に戻る" : "離席"}</button><span className="toolbar-separator" /><button onClick={stopSession} disabled={busy}>終了</button><span className="toolbar-info">{localAddress}</span></nav>
          <section className="messenger-layout">
            <aside className="users-pane"><div className="pane-title">ユーザー一覧 <span>{peers.length}</span></div>{peers.length === 0 ? <div className="empty-state">ユーザーを検索中です…</div> : <ul className="peer-list">{peers.map((peer) => <li key={peer.address} className={selectedTarget === peer.address ? "selected" : ""}><button className="peer-select" onClick={() => setSelectedTarget(peer.address)}><span className="presence-dot" /><span className="peer-meta"><strong>{identityLabel(peer.peer)}</strong><small>{peer.address}{peer.peer.is_absent ? " (離席中)" : ""}</small></span></button></li>)}</ul>}</aside>
            <section className="conversation-pane"><div className="conversation-title">{selectedPeer ? <><strong>{identityLabel(selectedPeer.peer)}</strong><small>{selectedPeer.address} · {selectedPeer.peer.supports_utf8 ? "UTF-8" : "CP932"}</small></> : <strong>送信先を選択してください</strong>}</div><div className="activity-list">{activity.length === 0 ? <div className="empty-state">メッセージと通知がここに表示されます。</div> : activity.map((item, index) => <div className="activity-item" key={String(index) + "-" + item}>{item}</div>)}</div><form className="composer" onSubmit={sendMessage}><textarea id="message" value={message} onChange={(event) => setMessage(event.target.value)} onKeyDown={(event) => { if (event.ctrlKey && event.key === "Enter") event.currentTarget.form?.requestSubmit(); }} placeholder={selectedPeer ? "メッセージを入力してください" : "ユーザーを選択してください"} disabled={!selectedPeer} rows={4} /><div className="composer-footer"><small>送信ボタンまたは Ctrl+Enter</small><button type="submit" disabled={busy || !selectedPeer || !message.trim()}>送信</button></div></form></section>
          </section>
        </>
      )}
      {error && <div className="error-banner">{error}</div>}<footer><span>IP Messenger互換 · IPMsgSec</span><span className={running ? "online" : ""}>● {running ? "オンライン" : "オフライン"}</span></footer>
    </main>
  );
}

export default App;
