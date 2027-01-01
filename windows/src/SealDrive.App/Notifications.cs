using Microsoft.Windows.AppNotifications;
using Microsoft.Windows.AppNotifications.Builder;

namespace SealDrive.App;

/// <summary>Windows notifications, with the name and the icon of the executable. Without them (app run as administrator), the app still works.</summary>
internal static class Notifications
{
    private static bool s_registered;

    /// <param name="invoked">Called on another thread when the user clicks a notification.</param>
    public static void Register(Action invoked)
    {
        try
        {
            if (!AppNotificationManager.IsSupported())
            {
                Diagnostics.Log("notifications are not available");
                return;
            }

            // Before Register: Windows would otherwise start another process for each click.
            AppNotificationManager.Default.NotificationInvoked += (_, _) => invoked();
            AppNotificationManager.Default.Register();
            s_registered = true;
        }
        catch (Exception e)
        {
            Diagnostics.Log("register for notifications", e);
        }
    }

    public static void Show(string title, string text)
    {
        if (!s_registered)
        {
            return;
        }

        try
        {
            var notification = new AppNotificationBuilder().AddText(title).AddText(text).BuildNotification();
            notification.ExpiresOnReboot = true;
            AppNotificationManager.Default.Show(notification);
        }
        catch (Exception e)
        {
            Diagnostics.Log("show a notification", e);
        }
    }

    /// <summary>On quit: also removes what was shown, which can name vaults and files, from the notification center.</summary>
    public static async Task UnregisterAsync()
    {
        if (!s_registered)
        {
            return;
        }

        s_registered = false;
        try
        {
            await AppNotificationManager.Default.RemoveAllAsync();
            AppNotificationManager.Default.Unregister();
        }
        catch (Exception e)
        {
            Diagnostics.Log("remove the notifications", e);
        }
    }
}
