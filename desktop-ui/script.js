const clockElement = document.getElementById("clock");
const controlTimeElement = document.getElementById("controlTime");
const batteryText = document.getElementById("batteryText");
const slider = document.getElementById("volumeSlider");

function twoDigit(value) {
  return String(value).padStart(2, "0");
}

function updateClock() {
  const now = new Date();
  const hh = twoDigit(now.getHours());
  const mm = twoDigit(now.getMinutes());
  const formatted = `${hh}:${mm}`;

  if (clockElement) {
    clockElement.textContent = formatted;
  }

  if (controlTimeElement) {
    controlTimeElement.textContent = formatted;
  }
}

function setupBatteryMock() {
  if (!batteryText) {
    return;
  }

  let pct = 80;
  setInterval(() => {
    pct = pct <= 22 ? 80 : pct - 1;
    batteryText.textContent = `${pct}%`;
  }, 4000);
}

function setupDockHoverFeedback() {
  const dockIcons = Array.from(document.querySelectorAll(".dock-icon"));

  dockIcons.forEach((icon) => {
    icon.addEventListener("mouseenter", () => {
      icon.style.transform = "scale(1.1) translateY(-2px)";
    });

    icon.addEventListener("mouseleave", () => {
      icon.style.transform = "";
    });
  });
}

function setupVolumeLabel() {
  if (!slider) {
    return;
  }

  slider.addEventListener("input", () => {
    slider.title = `Volume ${slider.value}%`;
  });

  slider.dispatchEvent(new Event("input"));
}

updateClock();
setInterval(updateClock, 1000);
setupBatteryMock();
setupDockHoverFeedback();
setupVolumeLabel();
