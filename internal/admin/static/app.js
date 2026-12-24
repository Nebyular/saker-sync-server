// Saker Sync admin: small progressive enhancements. Everything works without it.
"use strict";
(function () {
  function announce(el, text) {
    var s = document.createElement("span");
    s.className = "copied";
    s.setAttribute("role", "status");
    s.textContent = text;
    el.after(s);
    setTimeout(function () { s.remove(); }, 2500);
  }
  function copy(text, el) {
    if (!navigator.clipboard) { return; }
    navigator.clipboard.writeText(text).then(function () { announce(el, "Copied"); }, function () {});
  }
  document.addEventListener("DOMContentLoaded", function () {
    // A Copy button after each value marked data-copy.
    document.querySelectorAll("[data-copy]").forEach(function (el) {
      if (!navigator.clipboard) { return; }
      var b = document.createElement("button");
      b.type = "button";
      b.className = "copy";
      b.textContent = "Copy";
      b.setAttribute("aria-label", "Copy " + el.textContent.trim());
      b.addEventListener("click", function () { copy(el.textContent.trim(), b); });
      el.after(b);
    });
    document.querySelectorAll("[data-copy-list]").forEach(function (b) {
      b.addEventListener("click", function () {
        var list = document.querySelector(b.getAttribute("data-copy-list"));
        if (!list) { return; }
        var lines = [];
        list.querySelectorAll("code").forEach(function (c) { lines.push(c.textContent.trim()); });
        copy(lines.join("\n"), b);
      });
    });
    // Delete buttons stay disabled until the name is typed exactly.
    document.querySelectorAll("input[data-confirm]").forEach(function (input) {
      var form = input.form;
      var button = form && form.querySelector("[data-confirm-button]");
      if (!button) { return; }
      var check = function () { button.disabled = input.value !== input.getAttribute("data-confirm"); };
      input.addEventListener("input", check);
      check();
    });
  });
})();
