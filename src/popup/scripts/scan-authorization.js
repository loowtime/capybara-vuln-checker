window.CapybaraScanAuthorization = (() => {
  let confirmedOrigin = null;

  function authorize(origin) {
    const target = new URL(origin);
    if (
      !["http:", "https:"].includes(target.protocol) ||
      target.origin !== origin
    ) {
      throw new Error("Authorization must be bound to an exact HTTP or HTTPS origin.");
    }
    confirmedOrigin = target.origin;
  }

  function consume(origin, checkboxChecked) {
    const authorized =
      checkboxChecked === true &&
      confirmedOrigin !== null &&
      confirmedOrigin === origin;
    confirmedOrigin = null;
    return authorized;
  }

  function revoke() {
    confirmedOrigin = null;
  }

  return { authorize, consume, revoke };
})();
