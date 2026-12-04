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
        window.enrolment = { ceremonyId: started.ceremony_id, options: started.options };
        status.textContent = "Enrolment started. Finishing it is not available yet.";
      }
    })
    .catch(function () {
      status.textContent = "Enrolment is not available now. Try again later.";
    });
})();
