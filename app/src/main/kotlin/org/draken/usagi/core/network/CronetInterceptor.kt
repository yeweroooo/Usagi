package org.draken.usagi.core.network

import android.content.Context
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.chromium.net.CronetEngine
import org.chromium.net.UrlRequest
import org.chromium.net.UrlResponseInfo
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.Executor
import java.util.concurrent.Executors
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
		private val contextProvider: Provider<Context>,
		private val settings: AppSettings,
	) : Interceptor {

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
		return executeViaCronet(request)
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

		// Copy headers dari OkHttp request
		request.headers.forEach { (name, value) ->
			builder.addHeader(name, value)
		}

		// Set HTTP method dan body
		when (request.method) {
			"GET" -> builder.setHttpMethod("GET")
			"HEAD" -> builder.setHttpMethod("HEAD")
			"POST" -> {
				builder.setHttpMethod("POST")
				request.body?.let { body ->
					val bodyBytes = ByteArrayOutputStream().let { baos ->
						body.writeTo(baos)
						baos.toByteArray()
					}
					builder.addHeader("Content-Type", body.contentType()?.toString() ?: "application/octet-stream")
					builder.uploadDataProvider = object : org.chromium.net.UploadDataProvider() {
						override fun getLength(): Long = bodyBytes.size.toLong()
						override fun read(uploadDataSink: org.chromium.net.UploadDataSink, byteBuffer: ByteBuffer) {
							byteBuffer.put(bodyBytes)
							uploadDataSink.onReadSucceeded(true)
						}
						override fun rewind(uploadDataSink: org.chromium.net.UploadDataSink) {
							uploadDataSink.onRewindSucceeded()
						}
					}
				}
			}
			else -> builder.setHttpMethod(request.method)
		}

		val urlRequest = builder.build()
		urlRequest.start()
		latch.await()
		urlRequest.cancel()

		errorHolder[0]?.let { throw it }

		val info = responseInfo[0] ?: throw java.io.IOException("No response from Cronet")
		val statusCode = info.httpStatusCode
		val headersBuilder = okhttp3.Headers.Builder()
		info.allHeaders.forEach { (name, value) ->
			headersBuilder.add(name, value)
		}

		val bodyBytes = bodyStream.toByteArray()
		val contentType = headersBuilder["Content-Type"]?.toMediaTypeOrNull()

		return Response.Builder()
			.request(request)
			.protocol(Protocol.HTTP_2)
			.code(statusCode)
			.message(if (statusCode in 200..299) "OK" else "Error")
			.headers(headersBuilder.build())
			.body(bodyBytes.toResponseBody(contentType))
			.build()
	}
}
