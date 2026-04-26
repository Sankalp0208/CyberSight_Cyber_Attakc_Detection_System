from plyer import notification
import time

def send_alert(label):
    try:
        notification.notify(
            title="🚨 Network Alert",
            message=f"Detected: {label}",
            app_name="Cyber Detector",
            timeout=5
        )
        time.sleep(0.2)  # IMPORTANT: prevents silent failure
    except Exception as e:
        print(f"Notification error: {e}")