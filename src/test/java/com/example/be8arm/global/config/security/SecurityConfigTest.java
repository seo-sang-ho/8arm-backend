package com.example.be8arm.global.config.security;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.data.jpa.mapping.JpaMetamodelMappingContext;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.example.be8arm.domain.chat.chatMessage.service.ChatMessageService;
import com.example.be8arm.domain.chat.chatRoom.controller.ChatRoomController;
import com.example.be8arm.domain.chat.chatRoom.service.ChatRoomService;
import com.example.be8arm.domain.file.auth.controller.fileController;
import com.example.be8arm.domain.file.auth.service.AwsAuthService;
import com.example.be8arm.domain.member.member.controller.MemberController;
import com.example.be8arm.domain.member.member.entity.Member;
import com.example.be8arm.domain.member.member.service.MemberService;
import com.example.be8arm.domain.recruitment.recruitment.controller.RecruitmentController;
import com.example.be8arm.domain.recruitment.recruitment.service.RecruitmentService;
import com.example.be8arm.global.jwt.JwtToken;
import com.example.be8arm.global.jwt.JwtTokenProvider;
import com.example.be8arm.global.security.UserPrincipal;

@WebMvcTest(controllers = {
    MemberController.class,
    RecruitmentController.class,
    ChatRoomController.class,
    fileController.class
})
@Import(SecurityConfig.class)
@TestPropertySource(properties = "custom.front.baseUrl=http://localhost:3000")
class SecurityConfigTest {
    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private JwtTokenProvider jwtTokenProvider;
    @MockBean
    private MemberService memberService;
    @MockBean
    private RecruitmentService recruitmentService;
    @MockBean
    private ChatRoomService chatRoomService;
    @MockBean
    private ChatMessageService chatMessageService;
    @MockBean
    private AwsAuthService awsAuthService;
    @MockBean
    private JpaMetamodelMappingContext jpaMetamodelMappingContext;

    @Test
    void registrationAndLoginArePublic() throws Exception {
        when(memberService.logIn(any(), any(), any())).thenReturn(
            JwtToken.builder().accessToken("test-access").refreshToken("test-refresh").build());

        mockMvc.perform(post("/api/members/join")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"username":"member01","password":"Password1!","checkPassword":"Password1!"}
                    """))
            .andExpect(status().isOk());

        mockMvc.perform(post("/api/members/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"username":"member01","password":"Password1!"}
                    """))
            .andExpect(status().isOk());
    }

    @Test
    void recruitmentListAndDetailArePublic() throws Exception {
        mockMvc.perform(get("/api/recruitments/list"))
            .andExpect(status().isOk());
        mockMvc.perform(get("/api/recruitments/list/1"))
            .andExpect(status().isOk());
    }

    @Test
    void protectedEndpointsRejectAnonymousRequests() throws Exception {
        mockMvc.perform(post("/api/recruitments/write")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/chat/room/1/messages"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/file/upload/url").param("prefix", "profiles"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/members/info"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    void authenticatedMemberCanReachProtectedEndpoint() throws Exception {
        Member member = Member.builder()
            .id(1L)
            .username("member01")
            .password("{noop}Password1!")
            .build();
        UserPrincipal principal = new UserPrincipal(
            member, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        UsernamePasswordAuthenticationToken auth =
            new UsernamePasswordAuthenticationToken(principal, "", principal.getAuthorities());

        mockMvc.perform(post("/api/recruitments/write")
                .with(authentication(auth))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isOk());
    }
}
