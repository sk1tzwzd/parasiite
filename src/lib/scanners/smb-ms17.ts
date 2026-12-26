/**
 * MS17-010 (EternalBlue) SMBv1 vulnerability check.
 *
 * Port of the well-known raw-socket check (nixawk / mdawsonuk Python script):
 * anonymous SMB1 negotiate → session setup → tree connect to IPC$ → Trans2
 * PeekNamedPipe with FID 0. Vulnerable servers answer STATUS_INSUFF_SERVER_RESOURCES
 * (0xC0000205); patched servers answer STATUS_INVALID_HANDLE / ACCESS_DENIED.
 *
 * Read-only: four SMB requests, no payload is written to the target.
 */

import net from "node:net";

export type Ms17010Result = {
  smb: boolean;
  vulnerable: boolean;
  os: string;
  status: number;
  detail: string;
};

function msg(type: number, body: Buffer): Buffer {
  const len = body.length;
  const nb = Buffer.from([type, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
  return Buffer.concat([nb, body]);
}

function smbHeader(command: number, flags2: [number, number], processId: [number, number], userId: number, muxId: number, treeId = 0): Buffer {
  const h = Buffer.alloc(32);
  h.write("\xffSMB", 0, "latin1");
  h[4] = command;
  h[9] = 0x18; // flags
  h[10] = flags2[0];
  h[11] = flags2[1];
  h[24] = treeId & 0xff;
  h[25] = (treeId >> 8) & 0xff;
  h[26] = processId[0];
  h[27] = processId[1];
  h[28] = userId & 0xff;
  h[29] = (userId >> 8) & 0xff;
  h[30] = muxId & 0xff;
  h[31] = (muxId >> 8) & 0xff;
  return h;
}

function negotiateRequest(): Buffer {
  const header = smbHeader(0x72, [0x01, 0x28], [0x2f, 0x4b], 0, 0x5ec5);
  const dialects = Buffer.concat([
    Buffer.from([0x02]), Buffer.from("LANMAN1.0\0", "latin1"),
    Buffer.from([0x02]), Buffer.from("LM1.2X002\0", "latin1"),
    Buffer.from([0x02]), Buffer.from("NT LANMAN 1.0\0", "latin1"),
    Buffer.from([0x02]), Buffer.from("NT LM 0.12\0", "latin1"),
  ]);
  const body = Buffer.concat([Buffer.from([0x00, 0x31, 0x00]), dialects]);
  return msg(0x00, Buffer.concat([header, body]));
}

function sessionSetupRequest(): Buffer {
  const header = smbHeader(0x73, [0x01, 0x20], [0x2f, 0x4b], 0, 0x5ec5);
  const fixed = Buffer.from([
    0x0d, // WordCount
    0xff, // AndXCommand = none
    0x00, // Reserved
    0x00, 0x00, // AndXOffset
    0xdf, 0xff, // MaxBufferSize
    0x02, 0x00, // MaxMpxCount
    0x01, 0x00, // VCNumber
    0x00, 0x00, 0x00, 0x00, // SessionKey
    0x00, 0x00, // ANISPasswordLength
    0x00, 0x00, // UnicodePasswordLength
    0x00, 0x00, 0x00, 0x00, // Reserved
    0x40, 0x00, 0x00, 0x00, // Capabilities
    0x26, 0x00, // ByteCount
  ]);
  const strings = Buffer.concat([
    Buffer.from([0x00]),
    Buffer.from([0x2e, 0x00]),
    Buffer.from("Windows 2000 2195\0", "latin1"),
    Buffer.from("Windows 2000 5.0\0", "latin1"),
  ]);
  return msg(0x00, Buffer.concat([header, fixed, strings]));
}

function treeConnectRequest(host: string, userId: number): Buffer {
  const header = smbHeader(0x75, [0x01, 0x20], [0x2f, 0x4b], userId, 0x5ec5);
  const ipc = Buffer.from(`\\\\${host}\\IPC$\0`, "latin1");
  const fixed = Buffer.from([
    0x04, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1a, 0x00, 0x00,
  ]);
  const service = Buffer.from([0x3f, 0x3f, 0x3f, 0x3f, 0x3f, 0x00]);
  return msg(0x00, Buffer.concat([header, fixed, ipc, service]));
}

function peekNamedPipeRequest(treeId: number, processId: number, userId: number, multiplexId: number): Buffer {
  const header = smbHeader(0x25, [0x01, 0x28], [processId & 0xff, (processId >> 8) & 0xff], userId, multiplexId, treeId);
  const fixed = Buffer.from([
    0x10, // WordCount
    0x00, 0x00, // TotalParameterCount
    0x00, 0x00, // TotalDataCount
    0xff, 0xff, // MaxParameterCount
    0xff, 0xff, // MaxDataCount
    0x00, // MaxSetupCount
    0x00, // Reserved
    0x00, 0x00, // Flags
    0x00, 0x00, 0x00, 0x00, // Timeout
    0x00, 0x00, // Reversed
    0x00, 0x00, // ParameterCount
    0x4a, 0x00, // ParameterOffset
    0x00, 0x00, // DataCount
    0x4a, 0x00, // DataOffset
    0x02, // SetupCount
    0x00, // Reserved
    0x23, 0x00, // PeekNamedPipe
    0x00, 0x00, // FID
    0x07, 0x00, // ByteCount
    0x5c, 0x50, 0x49, 0x50, 0x45, 0x5c, 0x00, // \PIPE\
  ]);
  return msg(0x00, Buffer.concat([header, fixed]));
}

class SmbSocket {
  private buffer = Buffer.alloc(0);
  private pending: Array<{ resolve: (b: Buffer) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }> = [];
  private error: Error | null = null;

  constructor(private readonly sock: net.Socket) {
    sock.on("data", (d: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, d]);
      this.pump();
    });
    sock.on("error", (e) => this.fail(e));
    sock.on("close", () => this.fail(new Error("SMB connection closed.")));
  }
  private fail(e: Error) {
    this.error = e;
    for (const p of this.pending.splice(0)) {
      clearTimeout(p.timer);
      p.reject(e);
    }
  }
  private pump() {
    while (this.pending.length && this.buffer.length >= 4) {
      const len = (this.buffer[1]! << 16) | (this.buffer[2]! << 8) | this.buffer[3]!;
      if (this.buffer.length < 4 + len) return;
      const frame = this.buffer.subarray(0, 4 + len);
      this.buffer = this.buffer.subarray(4 + len);
      const p = this.pending.shift()!;
      clearTimeout(p.timer);
      p.resolve(Buffer.from(frame));
    }
  }
  request(packet: Buffer, timeoutMs = 6000): Promise<Buffer> {
    if (this.error) return Promise.reject(this.error);
    return new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending = this.pending.filter((p) => p.timer !== timer);
        reject(new Error("SMB response timed out."));
      }, timeoutMs);
      this.pending.push({ resolve, reject, timer });
      this.sock.write(packet);
    });
  }
}

function ntStatus(frame: Buffer): number {
  if (frame.length < 13) return -1;
  return (frame[9]! | (frame[10]! << 8) | (frame.readUInt16LE(11) << 16)) >>> 0;
}

export async function checkMs17010(host: string, port = 445, timeoutMs = 6000): Promise<Ms17010Result> {
  const sock = net.createConnection({ host, port });
  const conn = new SmbSocket(sock);
  const connectTimer = setTimeout(() => sock.destroy(new Error("SMB connect timed out.")), timeoutMs);
  try {
    await new Promise<void>((resolve, reject) => {
      sock.once("connect", () => resolve());
      sock.once("error", reject);
      sock.once("timeout", () => reject(new Error("SMB connect timed out.")));
    });
    clearTimeout(connectTimer);

    // 1) Negotiate — SMB1 answer means classic SMB dialect support.
    const neg = await conn.request(negotiateRequest(), timeoutMs);
    const isSmb1 = neg.length >= 36 && neg.subarray(4, 8).toString("latin1") === "\xffSMB";
    const isSmb2 = neg.length >= 8 && (neg.subarray(4, 8).toString("latin1") === "\xfeSMB" || neg.subarray(4, 6).toString("latin1") === "\xfdS");
    if (!isSmb1) {
      return {
        smb: true,
        vulnerable: false,
        os: "",
        status: isSmb2 ? 0 : ntStatus(neg),
        detail: isSmb2 ? "Server negotiated SMB2 only (SMBv1 disabled) — not exposed to MS17-010." : "SMB negotiate answer was not SMB1.",
      };
    }

    // 2) Session setup (anonymous).
    const sess = await conn.request(sessionSetupRequest(), timeoutMs);
    const sessStatus = ntStatus(sess);
    if (sessStatus !== 0) {
      return { smb: true, vulnerable: false, os: "", status: sessStatus, detail: `SMB session setup failed (NT status 0x${sessStatus.toString(16)}).` };
    }
    const userId = sess.readUInt16LE(32);
    const ssBody = sess.subarray(36);
    const nul = ssBody.indexOf(0, 9);
    const os = ssBody.subarray(9, nul > 9 ? nul : ssBody.length).toString("latin1").replace(/[^\x20-\x7e]/g, "").trim();

    // 3) Tree connect to IPC$.
    const tree = await conn.request(treeConnectRequest(host, userId), timeoutMs);
    const treeStatus = ntStatus(tree);
    if (treeStatus !== 0) {
      return { smb: true, vulnerable: false, os, status: treeStatus, detail: `Tree connect to IPC$ failed (NT status 0x${treeStatus.toString(16)}).` };
    }
    const treeId = tree.readUInt16LE(28);
    const processId = tree.readUInt16LE(30);
    const uid = tree.readUInt16LE(32);
    const multiplexId = tree.readUInt16LE(34);

    // 4) Trans2 PeekNamedPipe on FID 0 — the MS17-010 probe.
    const peek = await conn.request(peekNamedPipeRequest(treeId, processId, uid, multiplexId), timeoutMs);
    const status = ntStatus(peek);
    const vulnerable = status === 0xc0000205;
    const detail =
      status === 0xc0000205
        ? "STATUS_INSUFF_SERVER_RESOURCES (0xC0000205) — the server is vulnerable to MS17-010 (EternalBlue)."
        : status === 0xc0000008 || status === 0xc0000022
          ? `Patched: NT status 0x${status.toString(16)} (STATUS_INVALID_HANDLE / ACCESS_DENIED).`
          : `Non-conclusive NT status 0x${status.toString(16)}.`;
    return { smb: true, vulnerable, os, status, detail };
  } catch (e) {
    return { smb: false, vulnerable: false, os: "", status: 0, detail: (e as Error).message };
  } finally {
    clearTimeout(connectTimer);
    sock.destroy();
  }
}
