"use strict";
(function () {
  var status = document.getElementById("status");
  var fragment = window.location.hash.slice(1);
  window.history.replaceState(null, "", window.location.pathname);
  var split = fragment.lastIndexOf(".");
  if (split < 1) {
    status.textContent = "This page needs an enrolment link.";
    return;
  }
  function decode(text) {
    var padded = text.replace(/-/g, "+").replace(/_/g, "/");
    var binary = window.atob(padded + "===".slice((padded.length + 3) % 4));
    return Uint8Array.from(binary, function (character) {
      return character.charCodeAt(0);
    });
  }
  function encode(buffer) {
    var binary = String.fromCharCode.apply(null, new Uint8Array(buffer));
    return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function finish(started) {
    var options = started.options;
    options.challenge = decode(options.challenge);
    options.user.id = decode(options.user.id);
    status.textContent = "Follow your device prompt to create the passkey.";
    return window.navigator.credentials.create({ publicKey: options }).then(function (created) {
      status.textContent = "Finishing the enrolment.";
      var credential = {
        id: created.id,
        rawId: encode(created.rawId),
        type: created.type,
        response: {
          clientDataJSON: encode(created.response.clientDataJSON),
          attestationObject: encode(created.response.attestationObject),
        },
      };
      return window.fetch("/enrol/finish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        referrerPolicy: "no-referrer",
        body: JSON.stringify({ ceremony_id: started.ceremony_id, credential: credential }),
      });
    }).then(function (response) {
      status.textContent = response.ok
        ? "The passkey is enrolled."
        : response.status === 400
          ? "The passkey could not be enrolled with this link."
          : "Enrolment is not available now. Try again later.";
    });
  }
  var body = JSON.stringify({ tenant: fragment.slice(0, split), code: fragment.slice(split + 1) });
  fragment = "";
  status.textContent = "Starting the enrolment.";
  window
    .fetch("/enrol/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "omit",
      referrerPolicy: "no-referrer",
      body: body,
    })
    .then(function (response) {
      if (response.status === 400) {
        status.textContent = "This enrolment link cannot be used.";
        return null;
      }
      if (!response.ok) {
        status.textContent = "Enrolment is not available now. Try again later.";
        return null;
      }
      return response.json();
    })
    .then(function (started) {
      if (started !== null) {
        return finish(started);
      }
      return null;
    })
    .catch(function () {
      status.textContent = "Enrolment is not available now. Try again later.";
    });
})();
