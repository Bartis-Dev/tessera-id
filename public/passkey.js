(function () {
  var lib = window.SimpleWebAuthnBrowser;
  var main = document.querySelector("main");
  var alertBox = main.querySelector('[role="alert"]');

  function fail(msg) {
    alertBox.textContent = msg;
    alertBox.hidden = false;
  }

  function post(path, body) {
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) throw new Error(data.error || "Request failed");
        return data;
      });
    });
  }

  // Runs one ceremony with a busy state on the button; message is shown if it fails.
  function wire(btn, failMsg, run) {
    if (!lib || !lib.browserSupportsWebAuthn()) {
      btn.disabled = true;
      fail("This browser does not support passkeys.");
      return;
    }
    btn.addEventListener("click", function () {
      alertBox.hidden = true;
      btn.disabled = true;
      btn.classList.add("busy");
      run().then(
        function () {
          var go = function () { window.location.assign(btn.dataset["return"]); };
          var mark = document.querySelector(".brand svg");
          // The two halves of the logo join before we leave; skipped under reduced motion.
          if (!mark || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return go();
          mark.classList.add("joined");
          setTimeout(go, 460);
        },
        function (e) {
          btn.disabled = false;
          btn.classList.remove("busy");
          // Cancelling or timing out the browser prompt surfaces as NotAllowedError; give it a plain message.
          if (e && e.name === "NotAllowedError") return fail("The request was cancelled or timed out. Try again.");
          fail((e && e.message) || failMsg);
        }
      );
    });
  }

  var signin = document.getElementById("signin");
  if (signin) {
    wire(signin, "Sign-in failed.", function () {
      return post("/webauthn/login/options", {}).then(function (o) {
        return lib.startAuthentication({ optionsJSON: o.options }).then(function (response) {
          return post("/webauthn/login/verify", { challengeId: o.challengeId, response: response });
        });
      });
    });
  }

  var add = document.getElementById("add-passkey");
  if (add) {
    wire(add, "Could not add the passkey.", function () {
      var name = document.getElementById("passkey-name").value;
      return post("/webauthn/register/options", {}).then(function (o) {
        return lib.startRegistration({ optionsJSON: o.options }).then(function (response) {
          return post("/webauthn/register/verify", { challengeId: o.challengeId, response: response, name: name });
        });
      });
    });
  }
})();
