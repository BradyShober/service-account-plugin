(function () {
  function showCredentialError(form, message) {
    var error = form.querySelector("[data-credential-form-error]");
    if (!error) {
      error = document.createElement("div");
      error.className = "jenkins-alert jenkins-alert-danger";
      error.setAttribute("role", "alert");
      error.setAttribute("data-credential-form-error", "");
      form.insertBefore(error, form.firstChild);
    }
    error.textContent = message;
  }

  function appendCredentialRow(accountId, credential) {
    var table = document.getElementById("service-account-credentials");
    var body = table.tBodies[0];
    var emptyRow = body.querySelector("[data-filter-empty]");
    if (
      Array.from(body.rows).some(function (row) {
        return row.dataset.credentialId === String(credential.id);
      })
    ) {
      return;
    }
    var row = document.createElement("tr");
    row.dataset.credentialId = credential.id;
    var values = [
      credential.label,
      credential.status,
      credential.createdAtDisplay,
      credential.expiresAtDisplay,
      credential.lastUsedAtDisplay,
    ];

    values.forEach(function (value) {
      var cell = document.createElement("td");
      cell.textContent = value == null ? "" : value;
      row.appendChild(cell);
    });

    var actionCell = document.createElement("td");
    actionCell.className = "service-account-credential-action";
    if (credential.status !== "revoked") {
      var linkTemplate = document.getElementById("service-account-credential-revoke-link-template");
      var revokeLink = linkTemplate.content.firstElementChild.cloneNode(true);
      var actionUrl =
        "../revokeCredential?accountId=" +
        encodeURIComponent(accountId) +
        "&credentialId=" +
        encodeURIComponent(credential.id);
      revokeLink.setAttribute("href", actionUrl);
      revokeLink.setAttribute("data-url", actionUrl);
      revokeLink.setAttribute("data-message", "Revoke credential " + credential.label + "?");
      actionCell.appendChild(revokeLink);
    }
    row.appendChild(actionCell);
    body.insertBefore(row, emptyRow);
    row.hidden = false;
    if (emptyRow) {
      emptyRow.hidden = true;
    }
    Behaviour.applySubtree(row, true);
    table.dispatchEvent(new Event("service-account-table-updated"));
  }

  function refreshCredentialTable() {
    return fetch(window.location.href, {
      cache: "no-store",
      headers: { Accept: "text/html" },
    })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("Could not refresh the credential table (HTTP " + response.status + ").");
        }
        return response.text();
      })
      .then(function (html) {
        var refreshedPage = new DOMParser().parseFromString(html, "text/html");
        var refreshedBody = refreshedPage.querySelector("#service-account-credentials tbody");
        var table = document.getElementById("service-account-credentials");
        var body = table && table.tBodies[0];
        if (!refreshedBody || !body) {
          throw new Error("The refreshed page did not contain the credential table.");
        }

        body.replaceChildren.apply(
          body,
          Array.from(refreshedBody.childNodes).map(function (node) {
            return document.importNode(node, true);
          }),
        );
        Behaviour.applySubtree(body, true);
        table.dispatchEvent(new Event("service-account-table-updated"));
      });
  }

  function showCredentialSuccess(form, response, tableUpdateFailed) {
    var content = document.createElement("div");
    if (tableUpdateFailed) {
      var warning = document.createElement("p");
      warning.className = "jenkins-alert jenkins-alert-warning";
      warning.textContent =
        "The credential was created, but the table could not be updated. Reload the page to view it.";
      content.appendChild(warning);
    }
    var message = document.createElement("p");
    message.textContent =
      "Copy and store this secret now. It cannot be retrieved after this dialog is closed.";
    content.appendChild(message);

    var usernameLine = document.createElement("p");
    usernameLine.appendChild(document.createTextNode("Username: "));
    var username = document.createElement("code");
    username.textContent = response.username;
    usernameLine.appendChild(username);
    content.appendChild(usernameLine);

    var secretLine = document.createElement("p");
    secretLine.appendChild(document.createTextNode("Secret: "));
    var secret = document.createElement("code");
    secret.id = "service-account-created-secret";
    secret.textContent = response.secret;
    secretLine.appendChild(secret);
    content.appendChild(secretLine);

    var dialog = form.closest("dialog");
    var title = dialog.querySelector(".jenkins-dialog__title > span");
    title.textContent = "Credential created";
    dialog.addEventListener(
      "close",
      function () {
        secret.textContent = "";
      },
      { once: true },
    );
    form.replaceWith(content);
  }

  function submitCredentialForm(form) {
    function submitCredential() {
      if (form.dataset.submitting === "true") {
        return;
      }
      if (typeof form.reportValidity === "function" && !form.reportValidity()) {
        return;
      }

      form.dataset.submitting = "true";
      var submit = form.querySelector(
        "button[type='submit'], button:not([type]), input[type='submit']",
      );
      if (submit) {
        submit.disabled = true;
      }
      var error = form.querySelector("[data-credential-form-error]");
      if (error) {
        error.remove();
      }

      var headers = window.crumb.wrap({
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
      });
      var body = new URLSearchParams(new FormData(form));
      fetch(form.action, {
        method: "POST",
        headers: headers,
        body: body,
      })
        .then(function (response) {
          return response.text().then(function (text) {
            var result;
            try {
              result = JSON.parse(text);
            } catch (parseError) {
              if (!response.ok) {
                throw new Error("Credential creation failed (HTTP " + response.status + ").");
              }
              throw new Error("The server returned an invalid credential response.");
            }
            if (!response.ok) {
              throw new Error(
                result.error || "Credential creation failed (HTTP " + response.status + ").",
              );
            }
            return result;
          });
        })
        .then(function (response) {
          if (!response.secret || !response.credential) {
            throw new Error("The server returned an incomplete credential response.");
          }
          refreshCredentialTable()
            .then(function () {
              showCredentialSuccess(form, response, false);
            })
            .catch(function () {
              try {
                appendCredentialRow(form.elements.namedItem("accountId").value, response.credential);
                showCredentialSuccess(form, response, false);
              } catch (error) {
                showCredentialSuccess(form, response, true);
              }
            });
        })
        .catch(function (error) {
          showCredentialError(form, error.message);
          form.dataset.submitting = "false";
          if (submit) {
            submit.disabled = false;
          }
        });
    }

    form.addEventListener(
      "submit",
      function (event) {
        event.preventDefault();
        event.stopImmediatePropagation();
        submitCredential();
      },
      true,
    );

    var submit = form.querySelector(
      "button[type='submit'], button:not([type]), input[type='submit']",
    );
    if (submit) {
      submit.addEventListener(
        "click",
        function (event) {
          event.preventDefault();
          event.stopImmediatePropagation();
          submitCredential();
        },
        true,
      );
    }
  }

  function bindDialogOpeners() {
    document.querySelectorAll("[data-service-account-dialog-template]").forEach(function (opener) {
      if (opener.dataset.dialogBound === "true") {
        return;
      }

      var templateId = opener.dataset.serviceAccountDialogTemplate;
      var template = document.getElementById(templateId);
      if (!template) {
        throw new Error("Missing service account dialog template: " + templateId);
      }

      opener.dataset.dialogBound = "true";
      var pending = false;
      opener.addEventListener("click", function (event) {
        event.preventDefault();
        if (pending) {
          return;
        }

        pending = true;
        try {
          var content = template.content.firstElementChild.cloneNode(true);
          if (templateId === "dialog-create-service-account-credential-template") {
            var credentialForm = content.matches("form")
              ? content
              : content.querySelector("form");
            if (!credentialForm) {
              throw new Error("Missing credential creation form in its dialog template.");
            }
            submitCredentialForm(credentialForm);
          }
          Behaviour.applySubtree(content, false);
          Promise.resolve(
            window.dialog.modal(content, {
              maxWidth: "550px",
              title: template.dataset.title,
            }),
          ).finally(function () {
            pending = false;
          });
        } catch (error) {
          pending = false;
          throw error;
        }
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindDialogOpeners, { once: true });
  } else {
    bindDialogOpeners();
  }
})();
