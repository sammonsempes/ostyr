"use strict";
(function () {
  var RETRY_SECONDS = 180;
  var PROMPT_SECONDS = 285;
  var ANSWER_SECONDS = 90;
  var LINK = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.[A-Za-z0-9_-]{43}$/;
  var TEXTS = {
    "en": {
      "heading": "Create your passkey",
      "button": "Create my passkey",
      "intro": "This page creates a passkey on this device. You will use it to sign in to Ostyr.",
      "waiting": "Follow what your device asks.",
      "badLink": "Open this page with the whole link, with the part after the # sign.",
      "startRefused": "This link was already used, has expired, is incomplete or is still in use. If you opened it less than 5 minutes ago, wait and open it again. Else ask the administrator for a new one.",
      "startBusy": "Too many tries. Wait one minute, then open the same link again.",
      "startSilent": "Ostyr does not answer now. Wait 5 minutes, then open the same link again.",
      "noPasskeys": "This browser cannot create a passkey. Use a recent browser.",
      "wrongAddress": "Open the link exactly as you received it, not with an IP address.",
      "held": "This device already holds a passkey for this account. Try to sign in. To add another device, wait 5 minutes, then open the same link there.",
      "cancelled": "Nothing was created. Press the button to try again.",
      "late": "Wait 5 minutes, then open the same link again. A link can be opened 5 times.",
      "wrongDevice": "This device cannot create the kind of passkey that Ostyr asks for. Use another device, with a screen lock.",
      "finishRefused": "The passkey was not accepted. Ask for a new link. If this device now shows a passkey for Ostyr that does not work, remove it.",
      "finishUnknown": "It is not known if the passkey was accepted. Try to sign in. If that fails, ask for a new link.",
      "done": "Your passkey is ready.",
      "signIn": "Sign in to Ostyr",
      "signInNoAddress": "You can now sign in on the Ostyr page.",
      "admin": "If you are the administrator: on the server, run the installation again with --new-admin-link; the README has the command.",
      "other": "Something went wrong. Wait 5 minutes, then open the same link again."
    },
    "fr": {
      "heading": "Créer votre clé d'accès",
      "button": "Créer ma clé d'accès",
      "intro": "Cette page crée une clé d'accès sur cet appareil. Elle vous servira à vous connecter à Ostyr.",
      "waiting": "Suivez ce que demande votre appareil.",
      "badLink": "Ouvrez cette page avec le lien entier, avec la partie après le signe #.",
      "startRefused": "Ce lien a déjà servi, a expiré, est incomplet ou est encore occupé. Si vous l'avez ouvert il y a moins de 5 minutes, attendez puis ouvrez-le de nouveau. Sinon, demandez-en un autre à l'administrateur.",
      "startBusy": "Trop d'essais. Attendez une minute, puis ouvrez de nouveau le même lien.",
      "startSilent": "Ostyr ne répond pas pour le moment. Attendez 5 minutes, puis ouvrez de nouveau le même lien.",
      "noPasskeys": "Ce navigateur ne peut pas créer de clé d'accès. Utilisez un navigateur récent.",
      "wrongAddress": "Ouvrez le lien exactement comme vous l'avez reçu, pas avec une adresse IP.",
      "held": "Cet appareil a déjà une clé d'accès pour ce compte. Essayez de vous connecter. Pour ajouter un autre appareil, attendez 5 minutes, puis ouvrez-y le même lien.",
      "cancelled": "Rien n'a été créé. Appuyez sur le bouton pour réessayer.",
      "late": "Attendez 5 minutes, puis ouvrez de nouveau le même lien. Un lien peut être ouvert 5 fois.",
      "wrongDevice": "Cet appareil ne peut pas créer la clé d'accès demandée. Utilisez un autre appareil, avec un verrouillage d'écran.",
      "finishRefused": "La clé d'accès n'a pas été acceptée. Demandez un nouveau lien. Si l'appareil montre maintenant une clé pour Ostyr qui ne marche pas, supprimez-la.",
      "finishUnknown": "On ne sait pas si la clé d'accès a été acceptée. Essayez de vous connecter. Si cela échoue, demandez un nouveau lien.",
      "done": "Votre clé d'accès est prête.",
      "signIn": "Se connecter à Ostyr",
      "signInNoAddress": "Vous pouvez maintenant vous connecter sur la page d'Ostyr.",
      "admin": "Si vous êtes l'administrateur : sur le serveur, relancez l'installation avec --new-admin-link ; la commande est dans le README.",
      "other": "Un problème est survenu. Attendez 5 minutes, puis ouvrez de nouveau le même lien."
    }
  };
  var CAUSES = {
    "start": {"400": "startRefused", "429": "startBusy", "none": "startSilent"},
    "create": {
      "SecurityError": "wrongAddress",
      "InvalidStateError": "held",
      "NotAllowedError": "cancelled",
      "AbortError": "cancelled",
      "NotSupportedError": "wrongDevice",
      "ConstraintError": "wrongDevice"
    },
    "finish": {"200": "done", "400": "finishRefused", "403": "finishRefused", "408": "finishRefused", "413": "finishRefused", "429": "finishUnknown", "none": "finishUnknown"}
  };
  var WITH_ADMIN = ["startRefused", "finishRefused", "finishUnknown"];
  var WITH_SIGN_IN = ["done", "held", "finishUnknown"];
  var language = String(window.navigator.language).indexOf("fr") === 0 ? "fr" : "en";
  var texts = TEXTS[language];
  var status = document.getElementById("status");
  var button = document.getElementById("create");
  var signInUrl = document.querySelector("main").getAttribute("data-sign-in") || "";
  var fragment = window.location.hash.slice(1);
  var ceremony = null;
  var pressedWall = 0;
  var pressedSteady = 0;
  function causeOf(step, outcome) {
    var row = typeof outcome === "number" && outcome >= 500 ? "none" : String(outcome);
    return Object.prototype.hasOwnProperty.call(CAUSES[step], row) ? CAUSES[step][row] : "other";
  }
  function elapsedSeconds() {
    return Math.max(Date.now() - pressedWall, window.performance.now() - pressedSteady) / 1000;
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
  function showSignIn(key) {
    var place = document.getElementById("sign-in");
    if (signInUrl.indexOf("https://") === 0) {
      var link = document.createElement("a");
      link.href = signInUrl;
      link.textContent = texts.signIn;
      place.replaceChildren(link);
      place.hidden = false;
    } else if (key === "done") {
      place.textContent = texts.signInNoAddress;
      place.hidden = false;
    }
  }
  function end(key) {
    ceremony = null;
    fragment = "";
    button.hidden = true;
    status.textContent = texts[key];
    if (WITH_ADMIN.indexOf(key) >= 0) {
      document.getElementById("admin").textContent = texts.admin;
      document.getElementById("admin").hidden = false;
    }
    if (WITH_SIGN_IN.indexOf(key) >= 0) {
      showSignIn(key);
    }
  }
  function post(path, body) {
    var controller = new window.AbortController();
    window.setTimeout(function () {
      controller.abort();
    }, ANSWER_SECONDS * 1000);
    return window.fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      signal: controller.signal,
      body: body,
    });
  }
  function finish(created) {
    var body = JSON.stringify({
      ceremony_id: ceremony.id,
      credential: {
        id: created.id,
        rawId: encode(created.rawId),
        type: created.type,
        response: {
          clientDataJSON: encode(created.response.clientDataJSON),
          attestationObject: encode(created.response.attestationObject),
        },
      },
    });
    ceremony = null;
    return post("/enrol/finish", body).then(
      function (response) {
        end(causeOf("finish", response.status));
      },
      function () {
        end(causeOf("finish", "none"));
      }
    );
  }
  function refused(error) {
    var key = causeOf("create", error.name);
    if (key === "cancelled" && elapsedSeconds() < RETRY_SECONDS) {
      status.textContent = texts.cancelled;
      button.disabled = false;
    } else {
      end(key === "cancelled" ? "late" : key);
    }
  }
  function prompt() {
    var elapsed = elapsedSeconds();
    if (elapsed >= RETRY_SECONDS) {
      end("late");
      return null;
    }
    ceremony.options.timeout = Math.min(ceremony.options.timeout, Math.floor((PROMPT_SECONDS - elapsed) * 1000));
    status.textContent = texts.waiting;
    return window.navigator.credentials.create({ publicKey: ceremony.options }).then(finish, refused);
  }
  function begin(started) {
    var options = started.options;
    options.challenge = decode(options.challenge);
    options.user.id = decode(options.user.id);
    if (options.excludeCredentials) {
      options.excludeCredentials.forEach(function (entry) {
        entry.id = decode(entry.id);
      });
    }
    ceremony = { id: started.ceremony_id, options: options };
    return prompt();
  }
  function start() {
    var split = fragment.lastIndexOf(".");
    var body = JSON.stringify({ tenant: fragment.slice(0, split), code: fragment.slice(split + 1) });
    fragment = "";
    pressedWall = Date.now();
    pressedSteady = window.performance.now();
    status.textContent = texts.waiting;
    return post("/enrol/start", body).then(
      function (response) {
        return response.status === 200 ? response.json().then(begin) : end(causeOf("start", response.status));
      },
      function () {
        end(causeOf("start", "none"));
      }
    );
  }
  window.history.replaceState(null, "", window.location.pathname);
  window.addEventListener("hashchange", function () {
    window.location.reload();
  });
  document.documentElement.lang = language;
  document.title = texts.heading;
  document.getElementById("heading").textContent = texts.heading;
  button.textContent = texts.button;
  button.addEventListener("click", function () {
    button.disabled = true;
    Promise.resolve(ceremony === null ? start() : prompt()).catch(function () {
      end("other");
    });
  });
  if (!LINK.test(fragment)) {
    end("badLink");
  } else if (!window.PublicKeyCredential) {
    end("noPasskeys");
  } else {
    status.textContent = texts.intro;
    button.hidden = false;
  }
})();
