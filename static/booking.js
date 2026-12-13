(function () {
  var form = document.getElementById("book-form");
  if (!form) return;
  var daily = parseFloat(form.dataset.daily), weekly = parseFloat(form.dataset.weekly);
  var min = parseInt(form.dataset.min, 10), max = parseInt(form.dataset.max, 10);
  var s = document.getElementById("start_date"), e = document.getElementById("end_date");
  var out = document.getElementById("price-out");
  function calc() {
    if (!s.value || !e.value) { out.textContent = "Choose both dates to see the price."; return; }
    var d = Math.round((new Date(e.value) - new Date(s.value)) / 86400000);
    if (d <= 0) { out.textContent = "The return date must be after the pickup date."; return; }
    if (d < min || d > max) { out.textContent = "This car rents for " + min + " to " + max + " days."; return; }
    var w = Math.floor(d / 7), r = d % 7, total = w * weekly + r * daily;
    document.getElementById("client_total").value = total;
    out.innerHTML = d + " days: " + w + " week(s) at Rs. " + weekly + " + " + r + " day(s) at Rs. " + daily +
      "<br><strong>Total Rs. " + total + "</strong>";
  }
  s.addEventListener("change", function () {
    if (s.value) { var n = new Date(s.value); n.setDate(n.getDate() + 1); e.min = n.toISOString().slice(0, 10); }
    calc();
  });
  e.addEventListener("change", calc);
})();
