package org.mbc.board.security;

import lombok.RequiredArgsConstructor;
import lombok.extern.log4j.Log4j2;
import org.mbc.board.domain.Member;
import org.mbc.board.domain.MemberRole;
import org.mbc.board.repository.MemberRepository;
import org.mbc.board.security.dto.MemberSecurityDTO;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

import java.util.*;

@Log4j2
@Service
@RequiredArgsConstructor
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    private final MemberRepository memberRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest)
            throws OAuth2AuthenticationException {

        ClientRegistration clientRegistration = userRequest.getClientRegistration();
        String clientName = clientRegistration.getClientName();

        OAuth2User oAuth2User = super.loadUser(userRequest);
        Map<String, Object> paramMap = oAuth2User.getAttributes();

        String email = null;

        switch(clientName){
            case "kakao":
                email = getKakaoEmail(paramMap);  // 하단에 메서드 추가
                break;
        }

        return generateDTO(email, paramMap);  // 하단에 메서드 추가 p756
    }

    private MemberSecurityDTO generateDTO(String email, Map<String, Object> params) {

        var result = memberRepository.findByEmail(email);

        if(result.isEmpty()){
            var member = Member.builder()
                    .mid(email)
                    .mpw(passwordEncoder.encode("1111"))
                    .email(email)
                    .social(true)
                    .build();
            member.addRole(MemberRole.USER);
            memberRepository.save(member);

            var memberSecurityDTO = new MemberSecurityDTO(member);
            memberSecurityDTO.setProps(params);

            return memberSecurityDTO;

        }else {
            var member = result.get();
	        return new MemberSecurityDTO(member);
        }
    }

    private String getKakaoEmail(Map<String, Object> paramMap) {

        Object value = paramMap.get("kakao_account");

        var accountMap = (LinkedHashMap) value; // map 종류중 하나

	    return (String) accountMap.get("email");
    }

}
