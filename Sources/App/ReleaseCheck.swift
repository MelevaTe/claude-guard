import Foundation

enum ReleaseCheck: Equatable {
    case noRelease
    case upToDate
    case update(version: String, url: URL)

    private struct Release: Decodable {
        var tag_name: String
        var draft: Bool
        var prerelease: Bool
    }

    static func latest(installedVersion: String, session: URLSession = .shared) async throws -> Self {
        let endpoint = URL(string: "https://api.github.com/repos/MelevaTe/claude-guard/releases/latest")!
        var request = URLRequest(url: endpoint, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        let (data, response) = try await session.data(for: request)
        guard let status = (response as? HTTPURLResponse)?.statusCode else { throw URLError(.badServerResponse) }
        return try result(installedVersion: installedVersion, status: status, data: data)
    }

    static func result(installedVersion: String, status: Int, data: Data) throws -> Self {
        if status == 404 { return .noRelease }
        guard status == 200 else { throw URLError(.badServerResponse) }
        let release = try JSONDecoder().decode(Release.self, from: data)
        guard !release.draft, !release.prerelease else { return .noRelease }
        let tag = release.tag_name
        let version = tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
        guard let installed = components(installedVersion), let published = components(version) else {
            throw URLError(.cannotParseResponse)
        }
        guard installed.lexicographicallyPrecedes(published) else { return .upToDate }
        let releases = URL(string: "https://github.com/MelevaTe/claude-guard/releases/tag/")!
        return .update(version: version, url: releases.appendingPathComponent(tag))
    }

    private static func components(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ part in
            !part.isEmpty && part.utf8.allSatisfy { (48...57).contains($0) }
        }) else { return nil }
        let numbers = parts.compactMap { Int($0) }
        return numbers.count == parts.count ? numbers : nil
    }
}
