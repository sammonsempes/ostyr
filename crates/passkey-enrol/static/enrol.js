"use strict";
(function () {
  var status = document.getElementById("status");
  var link = window.location.hash;
  window.history.replaceState(null, "", window.location.pathname);
  if (link.length > 1) {
    status.textContent = "Enrolment is not available yet.";
  } else {
    status.textContent = "This page needs an enrolment link.";
  }
})();
