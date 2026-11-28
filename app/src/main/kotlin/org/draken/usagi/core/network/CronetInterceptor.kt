package org.draken.usagi.core.network

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import okhttp3.Cookie
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.chromium.net.CronetEngine
import org.chromium.net.UrlRequest
import org.chromium.net.UrlResponseInfo
import org.draken.usagi.core.network.cookies.MutableCookieJar
import java.io.ByteArrayOutputStream
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton
import javax.inject.Provider

/**
 * Hybrid Cronet interceptor: request ke domain yang terdaftar di
 * [AppSettings.cronetDomains] akan di-eksekusi via Cronet (Chrome network stack)
 * sehingga TLS fingerprint-nya sama dengan browser dan tidak terdeteksi sebagai
 * bot oleh Cloudflare. Request lain tetap lewat OkHttp seperti biasa.
 *
 * Cookie (termasuk cf_clearance) tetap di-share karena CronetEngine dikonfigurasi
 * dengan storage yang sama / atau cookie di-inject manual via header.
 */
@Singleton
class CronetInterceptor
	@Inject
	constructor(
		private val contextProvider: Provider<@ApplicationContext Context>,
		private val settings: AppSettings,
		private val cookieJar: MutableCookieJar,
	) : Interceptor {

	companion object {
		private val RESTRICTED_HEADERS = setOf(
			"host", "connection", "content-length", "transfer-encoding", "cookie", "content-type",
		)
		private const val REQUEST_TIMEOUT_SECONDS = 60L
	}

	@Volatile
	private var cronetEngine: CronetEngine? = null

	private val executor: Executor = Executors.newSingleThreadExecutor()

	private fun getEngine(): CronetEngine {
		return cronetEngine ?: synchronized(this) {
			cronetEngine ?: CronetEngine.Builder(contextProvider.get())
				.enableHttp2(true)
				.enableQuic(false)
				.build()
				.also { cronetEngine = it }
		}
	}

	private fun shouldUseCronet(host: String): Boolean {
		val domains = settings.cronetDomains
		return domains.any { host == it || host.endsWith(".$it") }
	}

	override fun intercept(chain: Interceptor.Chain): Response {
		val request = chain.request()
		if (!shouldUseCronet(request.url.host)) {
			return chain.proceed(request)
		}
		return try {
			executeViaCronet(request)
		} catch (e: Exception) {
			// Fallback ke OkHttp kalau Cronet gagal (init engine atau request error)
			chain.proceed(request)
		}
	}

	private fun executeViaCronet(request: Request): Response {
		val engine = getEngine()
		val url = request.url.toString()

		// Kumpulkan response body via Cronet callback
		val bodyStream = ByteArrayOutputStream()
		val responseInfo = arrayOfNulls<UrlResponseInfo>(1)
		val errorHolder = arrayOfNulls<Throwable>(1)
		val latch = java.util.concurrent.CountDownLatch(1)

		val callback = object : UrlRequest.Callback() {
			override fun onRedirectReceived(
				request: UrlRequest,
				info: UrlResponseInfo,
				newLocationUrl: String,
			) {
				request.followRedirect()
			}

			override fun onResponseStarted(request: UrlRequest, info: UrlResponseInfo) {
				responseInfo[0] = info
				request.read(ByteBuffer.allocateDirect(64 * 1024))
			}

			override fun onReadCompleted(
				request: UrlRequest,
				info: UrlResponseInfo,
				byteBuffer: ByteBuffer,
			) {
				byteBuffer.flip()
				val bytes = ByteArray(byteBuffer.remaining())
				byteBuffer.get(bytes)
				bodyStream.write(bytes)
				byteBuffer.clear()
				request.read(byteBuffer)
			}

			override fun onSucceeded(request: UrlRequest, info: UrlResponseInfo) {
				responseInfo[0] = info
				latch.countDown()
			}

			override fun onFailed(request: UrlRequest, info: UrlResponseInfo?, error: org.chromium.net.CronetException) {
				errorHolder[0] = error
				latch.countDown()
			}

			override fun onCanceled(request: UrlRequest, info: UrlResponseInfo?) {
				errorHolder[0] = java.io.IOException("Request canceled")
				latch.countDown()
			}
		}

		val builder = engine.newUrlRequestBuilder(url, callback, executor)

		// Copy headers dari OkHttp request, kecuali yang di-restrict / di-handle manual
		request.headers.forEach { (name, value) ->
			if (name.lowercase() !in RESTRICTED_HEADERS) {
				builder.addHeader(name, value)
			}
		}

		// Inject cookie dari CookieJar (termasuk cf_clearance)
		val cookies = cookieJar.loadForRequest(request.url)
		if (cookies.isNotEmpty()) {
			builder.addHeader("Cookie", cookies.joinToString("; ") { "${it.name}=${it.value}" })
		}

		// Set HTTP method dan body
		when (request.method) {
			"GET" -> builder.setHttpMethod("GET")
			"HEAD" -> builder.setHttpMethod("HEAD")
			"POST" -> {
				builder.setHttpMethod("POST")
				request.body?.let { body ->
					val bodyBytes = okio.Buffer().also { body.writeTo(it) }.readByteArray()
					builder.addHeader("Content-Type", body.contentType()?.toString() ?: "application/octet-stream")
					builder.uploadDataProvider = object : org.chromium.net.UploadDataProvider() {
						private var offset = 0
						override fun getLength(): Long = bodyBytes.size.toLong()
						override fun read(uploadDataSink: org.chromium.net.UploadDataSink, byteBuffer: ByteBuffer) {
							val chunk = minOf(byteBuffer.remaining(), bodyBytes.size - offset)
							byteBuffer.put(bodyBytes, offset, chunk)
							offset += chunk
							uploadDataSink.onReadSucceeded(offset >= bodyBytes.size)
						}
						override fun rewind(uploadDataSink: org.chromium.net.UploadDataSink) {
							offset = 0
							uploadDataSink.onRewindSucceeded()
						}
					}
				}
			}
			else -> builder.setHttpMethod(request.method)
		}

		val urlRequest = builder.build()
		urlRequest.start()
		val finished = latch.await(REQUEST_TIMEOUT_SECONDS, TimeUnit.SECONDS)
		urlRequest.cancel()

		if (!finished) {
			throw SocketTimeoutException("Cronet request timed out after ${REQUEST_TIMEOUT_SECONDS}s: $url")
		}
		errorHolder[0]?.let { throw it }

		val info = responseInfo[0] ?: throw java.io.IOException("No response from Cronet")
		val statusCode = info.httpStatusCode
		val headersBuilder = okhttp3.Headers.Builder()
		info.allHeaders.forEach { (name, values) ->
			values.forEach { value -> headersBuilder.add(name, value) }
		}
		val responseHeaders = headersBuilder.build()

		// Simpan Set-Cookie dari response Cronet ke CookieJar
		val responseCookies = Cookie.parseAll(request.url, responseHeaders)
		if (responseCookies.isNotEmpty()) {
			cookieJar.saveFromResponse(request.url, responseCookies)
		}

		val bodyBytes = bodyStream.toByteArray()
		val contentType = headersBuilder["Content-Type"]?.toMediaTypeOrNull()

		return Response.Builder()
			.request(request)
			.protocol(Protocol.HTTP_2)
			.code(statusCode)
			.message(if (statusCode in 200..299) "OK" else "Error")
			.headers(responseHeaders)
			.body(bodyBytes.toResponseBody(contentType))
			.build()
	}
}
