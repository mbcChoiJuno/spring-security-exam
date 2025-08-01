package org.mbc.board.security.dto;

import lombok.Getter;
import lombok.Setter;
import lombok.ToString;
import org.mbc.board.domain.Member;
import org.mbc.board.domain.MemberRole;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.util.Collection;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

@Getter
@Setter
@ToString
public class MemberSecurityDTO extends User implements OAuth2User {

	private String mid;
	private String mpw;
	private String email;
	private boolean del;
	private boolean social;

	// 소셜 로그인 정보
	private Map<String, Object> props;

	public MemberSecurityDTO(Member member) {
		super(
				member.getMid(),
				member.getMpw(),
				convertRolesToAuthorities(member.getRoleSet())
		);

		this.mid = member.getMid();
		this.mpw = member.getMpw();
		this.email = member.getEmail();
		this.del = member.isDel();
		this.social = member.isSocial();
	}

	@Override
	public Map<String, Object> getAttributes() {
		return this.getProps();
	}

	@Override
	public String getName() {
		return this.mid;
	}

	private static Collection<? extends GrantedAuthority> convertRolesToAuthorities(Set<MemberRole> roles) {
		return roles.stream()
				.map(role -> new SimpleGrantedAuthority("ROLE_" + role.name()))
				.collect(Collectors.toList());
	}
}
