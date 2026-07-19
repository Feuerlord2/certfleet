if (document.body.dataset.refresh === "1") {
  setInterval(function () {
    if (!document.hidden) window.location.reload();
  }, 30000);
}
