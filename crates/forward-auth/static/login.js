(function () {
  "use strict";
  var form = document.getElementById("login-form");
  var failure = document.getElementById("login-error");
  var logout = document.getElementById("logout");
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
      headers: JSON_TYPE,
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
    return post("/login/start", { username: username }).then(function (started) {
      var options = started.options.publicKey;
      return navigator.credentials.get({
        publicKey: {
          challenge: decode(options.challenge),
          rpId: options.rpId,
          timeout: options.timeout,
          userVerification: options.userVerification
        }
      }).then(function (credential) {
        return post("/login/finish", { challenge_id: started.challenge_id, response: assertion(credential) });
      });
    });
  }

  if (form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      failure.hidden = true;
      signIn(form.elements.username.value).then(function (done) {
        window.location.assign(done.next);
      }, function () {
        failure.hidden = false;
        window.setTimeout(function () { window.location.assign("/login"); }, 1500);
      });
    });
  }

  if (logout) {
    logout.addEventListener("click", function () {
      fetch("/logout", { method: "POST", credentials: "same-origin" }).then(function () {
        window.location.assign("/");
      });
    });
  }
}());
