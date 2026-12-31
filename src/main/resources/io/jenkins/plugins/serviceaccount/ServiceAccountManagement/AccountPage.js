function initializePageCrumb() {
  var crumbInput = document.getElementById("service-account-crumb");
  if (
    crumbInput &&
    window.crumb &&
    typeof window.crumb.init === "function"
  ) {
    window.crumb.init(crumbInput.name, crumbInput.value);
  }
}

function installDialogConfirmationFallback() {
  if (
    !window.dialog ||
    typeof window.dialog.confirm !== "function" ||
    window.dialog.confirm.__serviceAccountFallback
  ) {
    return;
  }

  var confirm = window.dialog.confirm;
  var pendingConfirmation = false;
  var confirmWithFallbackLabels = function (title, options) {
    if (!window.dialog.translations) {
      window.dialog.translations = {};
    }
    if (!window.dialog.translations.yes) {
      window.dialog.translations.yes = "Yes";
    }

    if (pendingConfirmation) {
      return Promise.reject();
    }

    pendingConfirmation = true;
    try {
      var labels = {
        cancelText: window.dialog.translations.cancel || "Cancel",
        okText: window.dialog.translations.yes
      };
      return Promise.resolve(
        confirm.call(window.dialog, title, Object.assign(labels, options || {}))
      ).finally(function () {
        pendingConfirmation = false;
      });
    } catch (error) {
      pendingConfirmation = false;
      throw error;
    }
  };
  confirmWithFallbackLabels.__serviceAccountFallback = true;
  window.dialog.confirm = confirmWithFallbackLabels;
}

initializePageCrumb();
document.addEventListener("DOMContentLoaded", initializePageCrumb);
installDialogConfirmationFallback();
document.addEventListener("DOMContentLoaded", installDialogConfirmationFallback);
