(function () {
  "use strict";
  var button = document.getElementById("step-up-confirm");
  var form = document.getElementById("step-up-form");
  var id = button.dataset.id;
  var base = "/step-up/" + button.dataset.kind + "/" + id;

  function decode(text) {
    var padded = text.replace(/-/g, "+").replace(/_/g, "/");
    var binary = atob(padded + "===".slice((padded.length + 3) % 4));
    return Uint8Array.from(binary, function (character) { return character.charCodeAt(0); }).buffer;
  }

  function encode(buffer) {
    var binary = String.fromCharCode.apply(null, new Uint8Array(buffer));
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function assertion(credential) {
    var answer = credential.response;
    var response = {
      clientDataJSON: encode(answer.clientDataJSON),
      authenticatorData: encode(answer.authenticatorData),
      signature: encode(answer.signature)
    };
    if (answer.userHandle !== null) { response.userHandle = encode(answer.userHandle); }
    return { id: credential.id, rawId: encode(credential.rawId), type: "public-key", response: response };
  }

  function post(step, body) {
    var headers = { "X-CSRF-Token": button.dataset.csrf };
    if (body !== undefined) { headers["Content-Type"] = "application/json"; }
    return fetch(base + "/" + step, { method: "POST", credentials: "same-origin", headers: headers, body: body }).then(function (reply) {
      if (!reply.ok) { throw { status: reply.status }; }
      return reply.json();
    });
  }

  function hideOutcomes() {
    document.querySelectorAll("[data-outcome]").forEach(function (line) { line.hidden = true; });
  }

  function showOutcome(status) {
    (document.getElementById("step-up-" + status) || document.getElementById("step-up-failed")).hidden = false;
  }

  function stepUp() {
    return post("begin").then(function (begun) {
      var options = begun.publicKey;
      return navigator.credentials.get({
        publicKey: {
          challenge: decode(options.challenge),
          rpId: options.rpId,
          timeout: options.timeout,
          userVerification: options.userVerification
        }
      });
    }).then(function (credential) {
      return post("complete", JSON.stringify(assertion(credential)));
    });
  }

  if (/^[0-9a-f]{32}$/.test(id)) {
    button.addEventListener("click", function () {
      button.disabled = true;
      hideOutcomes();
      stepUp().then(function () {
        form.submit();
      }).catch(function (error) {
        showOutcome(error.status);
        button.disabled = false;
      });
    });
  }
}());
