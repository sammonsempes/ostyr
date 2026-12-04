(function () {
  "use strict";
  var form = document.getElementById("passkey-form");
  var failure = document.getElementById("passkey-error");
  var JSON_TYPE = { "Content-Type": "application/json" };

  function decode(text) {
    var padded = text.replace(/-/g, "+").replace(/_/g, "/");
    var binary = atob(padded + "===".slice((padded.length + 3) % 4));
    return Uint8Array.from(binary, function (character) { return character.charCodeAt(0); }).buffer;
  }

  function encode(buffer) {
    var binary = String.fromCharCode.apply(null, new Uint8Array(buffer));
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function post(path, body) {
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: Object.assign({ "X-CSRF-Token": form.dataset.csrf }, JSON_TYPE),
      body: JSON.stringify(body)
    }).then(function (reply) {
      if (!reply.ok) { throw new Error("refused"); }
      return reply.json();
    });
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

  function signIn(username) {
    return post("/login/passkey/start", { username: username }).then(function (started) {
      var options = started.publicKey;
      return navigator.credentials.get({
        publicKey: {
          challenge: decode(options.challenge),
          rpId: options.rpId,
          timeout: options.timeout,
          userVerification: options.userVerification
        }
      }).then(function (credential) {
        return post("/login/passkey/finish", { challenge_id: started.challenge_id, response: assertion(credential) });
      });
    });
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    failure.hidden = true;
    signIn(form.elements.username.value).then(function () {
      window.location.assign("/alerts");
    }, function () {
      failure.hidden = false;
    });
  });
}());
