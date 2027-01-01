namespace SealDrive.Server;

internal sealed class ConfigurationException(string message, Exception? innerException = null) : Exception(message, innerException);
