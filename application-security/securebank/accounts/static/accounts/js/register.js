
//Frontend checker for register, to see if password match etc.
(function () {
    var password = document.getElementById("id_password");
    var confirm = document.getElementById("id_password_confirm");
    var hint = document.getElementById("matchHint");
    var rules = {
        length: function (p) { return p.length >= 8; },
        upper: function (p) { return /[A-Z]/.test(p); },
        lower: function (p) { return /[a-z]/.test(p); },
        number: function (p) { return /[0-9]/.test(p); },
        special: function (p) { return /[^A-Za-z0-9]/.test(p); }
    };

    function update() {
        Object.keys(rules).forEach(function (name) {
            var item = document.querySelector('[data-rule="' + name + '"]');
            var ok = rules[name](password.value);
            item.classList.toggle("sb-rule-ok", ok);
            item.querySelector("i").className = ok ? "bi bi-check-circle-fill" : "bi bi-circle";
        });

        if (!confirm.value) {
            hint.textContent = "";
            hint.className = "form-text";
        } else if (confirm.value === password.value) {
            hint.textContent = "Passwords match.";
            hint.className = "form-text text-success";
        } else {
            hint.textContent = "Passwords do not match.";
            hint.className = "form-text text-danger";
        }
    }

    password.addEventListener("input", update);
    confirm.addEventListener("input", update);
})();
