(function () {
  "use strict";
  var DATA = 0;
  var SIZE = 1;
  var CLOSE = 2;
  var END = 3;
  var MESSAGE_BYTES = 65536;
  var SEND_MS = 10;
  var FIT_MS = 100;
  var MIN_COLUMNS = 2;
  var MAX_COLUMNS = 400;
  var MAX_ROWS = 200;
  var SCROLL_BAR = 14;
  var PIECE_BYTES = 256;
  var WAITING_BYTES = 32 * 1024 * 1024;
  var WAITING_MESSAGES = 8192;
  var TYPED_BYTES = 4 * 1024 * 1024;
  var PASTE_BYTES = 1024 * 1024;
  var REPEATS = 1000;
  var REPEATED_CHARACTERS = 32;
  var CELL_CHARACTERS = 4096;
  var CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;

  var frame = document.getElementById("terminal");
  var closer = document.getElementById("terminal-close");
  var question = document.getElementById("terminal-paste-lines").textContent;
  var encoder = new TextEncoder();
  var waiting = { bytes: 0, messages: 0 };
  var typed = { bytes: new Uint8Array(TYPED_BYTES), from: 0, to: 0, timer: null };
  var phase = "joining";
  var fitting = null;
  var socket = null;
  var terminal = new Terminal({
    disableStdin: true,
    linkHandler: { activate: function () {} },
    logLevel: "off",
    scrollback: 1000
  });

  function show(id) {
    document.getElementById(id).hidden = false;
  }

  function hidePasteLines() {
    document.querySelectorAll("[data-paste]").forEach(function (line) { line.hidden = true; });
  }

  function finish(end) {
    if (phase === "ended") { return; }
    phase = "ended";
    clearTimeout(typed.timer);
    terminal.options.disableStdin = true;
    closer.disabled = true;
    hidePasteLines();
    document.getElementById("terminal-waiting").hidden = true;
    show(document.getElementById("terminal-end-" + end) === null ? "terminal-end-general" : "terminal-end-" + end);
    if (end === "81") { terminal.dispose(); }
    if (socket !== null) { socket.close(); }
  }

  function send(tag, bytes) {
    var message = new Uint8Array(bytes.length + 1);
    message[0] = tag;
    message.set(bytes, 1);
    socket.send(message);
  }

  function flush() {
    var bytes = typed.bytes.subarray(typed.from, Math.min(typed.to, typed.from + MESSAGE_BYTES));
    typed.from += bytes.length;
    typed.timer = typed.from < typed.to ? setTimeout(flush, SEND_MS) : null;
    send(DATA, bytes);
  }

  function gather(bytes) {
    if (bytes.length === 0) { return; }
    if (typed.to - typed.from + socket.bufferedAmount + bytes.length > TYPED_BYTES) { finish("flood"); return; }
    if (typed.to + bytes.length > TYPED_BYTES) {
      typed.bytes.copyWithin(0, typed.from, typed.to);
      typed.to -= typed.from;
      typed.from = 0;
    }
    typed.bytes.set(bytes, typed.to);
    typed.to += bytes.length;
    if (typed.timer === null) { typed.timer = setTimeout(flush, SEND_MS); }
  }

  function sendSize() {
    send(SIZE, [terminal.cols >> 8, terminal.cols & 255, terminal.rows >> 8, terminal.rows & 255]);
  }

  function fit() {
    var screen = frame.querySelector(".xterm-screen").getBoundingClientRect();
    var columns = Math.floor((frame.clientWidth - SCROLL_BAR) / (screen.width / terminal.cols));
    var rows = Math.floor(frame.clientHeight / (screen.height / terminal.rows));
    if (!Number.isFinite(columns) || !Number.isFinite(rows)) { return; }
    columns = Math.min(Math.max(columns, MIN_COLUMNS), MAX_COLUMNS);
    rows = Math.min(Math.max(rows, 1), MAX_ROWS);
    if (columns === terminal.cols && rows === terminal.rows) { return; }
    terminal.resize(columns, rows);
    if (phase === "open") { sendSize(); }
  }

  function fitLater() {
    if (fitting !== null) { return; }
    fitting = setTimeout(function () {
      fitting = null;
      if (phase !== "ended") { fit(); }
    }, FIT_MS);
  }

  function draw(bytes) {
    var start;
    waiting.bytes += bytes.length;
    waiting.messages += 1;
    if (waiting.bytes > WAITING_BYTES || waiting.messages > WAITING_MESSAGES) { finish("flood"); return; }
    for (start = 0; start < bytes.length; start += PIECE_BYTES) {
      terminal.write(bytes.subarray(start, start + PIECE_BYTES));
    }
    terminal.write("", function () {
      waiting.bytes -= bytes.length;
      waiting.messages -= 1;
      if (longCell(CELL_CHARACTERS)) {
        finish("flood");
        terminal.reset();
      }
    });
  }

  function receive(event) {
    var bytes;
    if (phase === "ended") { return; }
    bytes = event.data instanceof ArrayBuffer ? new Uint8Array(event.data) : [];
    if (bytes[0] === DATA) {
      draw(bytes.subarray(1));
    } else if (bytes[0] === END && bytes.length === 2) {
      finish(bytes[1].toString(16).padStart(2, "0"));
    } else {
      finish("general");
    }
  }

  function join(handle) {
    socket = new WebSocket("wss://" + location.host + "/terminal/ws?handle=" + handle);
    socket.binaryType = "arraybuffer";
    socket.addEventListener("message", receive);
    socket.addEventListener("close", function () { finish(phase === "open" ? "lost" : "refused"); });
    socket.addEventListener("open", function () {
      if (phase === "ended") { return; }
      phase = "open";
      document.getElementById("terminal-waiting").hidden = true;
      terminal.options.disableStdin = false;
      sendSize();
      terminal.focus();
    });
  }

  function longCell(limit) {
    var buffer = terminal.buffer.active;
    var line = buffer.getLine(buffer.baseY + buffer.cursorY);
    return [1, 2].some(function (back) {
      var cell = line === undefined ? undefined : line.getCell(buffer.cursorX - back);
      return cell !== undefined && cell.getChars().length > limit;
    });
  }

  function guardRepeats() {
    ["I", "L", "M", "S", "T", "Z", "b"].forEach(function (final) {
      terminal.parser.registerCsiHandler({ final: final }, function (params) {
        return params[0] > REPEATS || (final === "b" && longCell(REPEATED_CHARACTERS));
      });
    });
  }

  function linesOf(text) {
    var lines = text.split(/\r\n|\r|\n/);
    return lines[lines.length - 1] === "" ? lines.length - 1 : lines.length;
  }

  function paste(event) {
    var text = event.clipboardData.getData("text/plain");
    event.preventDefault();
    event.stopPropagation();
    hidePasteLines();
    if (phase !== "open") { return; }
    if (text.length > PASTE_BYTES || encoder.encode(text).length > PASTE_BYTES) {
      show("terminal-paste-large");
    } else if (CONTROL.test(text)) {
      show("terminal-paste-control");
    } else if (!/[\r\n]/.test(text) || confirm(question + " " + linesOf(text))) {
      terminal.paste(text);
    }
  }

  function closeByUser() {
    if (phase === "open") { send(CLOSE, []); }
    finish("05");
  }

  function leaveFrame(event) {
    if (event.ctrlKey && event.shiftKey && !event.altKey && !event.metaKey && event.key === "ArrowUp") {
      event.preventDefault();
      event.stopPropagation();
      closer.focus();
    }
  }

  function start() {
    var handle = frame.getAttribute("data-handle") || "";
    frame.removeAttribute("data-handle");
    guardRepeats();
    terminal.onData(function (text) { gather(encoder.encode(text)); });
    terminal.onBinary(function (text) {
      gather(Uint8Array.from(text, function (character) { return character.charCodeAt(0) & 255; }));
    });
    frame.addEventListener("paste", paste, true);
    frame.addEventListener("keydown", leaveFrame, true);
    closer.addEventListener("click", closeByUser);
    addEventListener("beforeunload", function (event) {
      if (phase === "open") { event.preventDefault(); }
    });
    addEventListener("pagehide", function () {
      finish("05");
      terminal.dispose();
    });
    terminal.open(frame);
    fit();
    new ResizeObserver(fitLater).observe(frame);
    if (/^[0-9a-f]{32}$/.test(handle)) { join(handle); } else { finish("refused"); }
  }

  start();
}());
