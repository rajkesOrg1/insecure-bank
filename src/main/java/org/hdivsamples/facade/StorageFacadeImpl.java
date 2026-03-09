package org.hdivsamples.facade;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

import org.springframework.stereotype.Service;

@Service
public class StorageFacadeImpl implements StorageFacade {

	private final String url = this.getClass().getClassLoader().getResource("").getPath() + "/avatars/";

	/**
	 * Validates and sanitizes the filename to prevent path traversal attacks.
	 * 
	 * @param fileName the user-provided filename
	 * @return the sanitized filename
	 * @throws SecurityException if the filename contains invalid characters or path traversal attempts
	 */
	private String validateAndSanitizeFileName(final String fileName) {
		if (fileName == null || fileName.trim().isEmpty()) {
			throw new SecurityException("Filename cannot be null or empty");
		}

		// Check for null byte injection
		if (fileName.indexOf('\0') != -1) {
			throw new SecurityException("Filename contains null byte");
		}

		// Use allowlist: only allow alphanumeric, dash, underscore, and dot
		// This prevents path traversal characters like / \ .. and other special characters
		if (!fileName.matches("^[a-zA-Z0-9._-]+$")) {
			throw new SecurityException("Filename contains invalid characters. Only alphanumeric, dots, hyphens, and underscores are allowed.");
		}

		// Additional check: prevent filenames starting with dot (hidden files) or containing consecutive dots
		if (fileName.startsWith(".") || fileName.contains("..")) {
			throw new SecurityException("Filename cannot start with a dot or contain consecutive dots");
		}

		return fileName;
	}

	/**
	 * Validates that the resolved file path is within the allowed base directory.
	 * 
	 * @param fileName the sanitized filename
	 * @return the validated File object
	 * @throws SecurityException if the path escapes the base directory
	 */
	private File validatePath(final String fileName) {
		try {
			File baseDir = new File(url).getCanonicalFile();
			File targetFile = new File(baseDir, fileName).getCanonicalFile();

			// Verify the canonical path of the target file is within the base directory
			if (!targetFile.getPath().startsWith(baseDir.getPath() + File.separator) && 
			    !targetFile.equals(baseDir)) {
				throw new SecurityException("Path traversal attempt detected");
			}

			return targetFile;
		} catch (IOException e) {
			throw new SecurityException("Error validating file path", e);
		}
	}

	@Override
	public boolean exists(final String fileName) {
		String sanitizedFileName = validateAndSanitizeFileName(fileName);
		File file = validatePath(sanitizedFileName);
		return file.exists();
	}

	@Override
	public File load(final String fileName) {
		String sanitizedFileName = validateAndSanitizeFileName(fileName);
		return validatePath(sanitizedFileName);
	}

	@Override
	public void save(final InputStream inputStream, final String name) throws IOException {
		String sanitizedName = validateAndSanitizeFileName(name);
		File file = validatePath(sanitizedName);
		Files.copy(inputStream, file.toPath(), StandardCopyOption.REPLACE_EXISTING);
	}
}