package com.example.be8arm.domain.chat.webSocket;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.Test;
import org.springframework.messaging.simp.config.ChannelRegistration;

class WebSocketConfigTest {
	@Test
	void registersDeliveryAuthorizationOnClientOutboundChannel() {
		ChatSubscriptionAuthorizationInterceptor subscriptionInterceptor =
			mock(ChatSubscriptionAuthorizationInterceptor.class);
		ChatDeliveryAuthorizationInterceptor deliveryInterceptor =
			mock(ChatDeliveryAuthorizationInterceptor.class);
		ChannelRegistration registration = mock(ChannelRegistration.class);
		WebSocketConfig config = new WebSocketConfig(
			subscriptionInterceptor, deliveryInterceptor);

		config.configureClientOutboundChannel(registration);

		verify(registration).interceptors(deliveryInterceptor);
	}
}
